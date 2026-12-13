using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Collections.Concurrent;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace Pnt;

internal sealed partial class PkiService(Store db, X509Certificate2 identity, StorageControl storage,
    CoordinatorMigration authority, RouteTransport routes, string dataDirectory,
    Func<string, string, CancellationToken, Task>? installTrust = null,
    Func<string, Message, CancellationToken, Task<Message>>? sendRequest = null,
    Func<string, string, CancellationToken, Task<bool>>? removeTrust = null)
{
    internal const string Request = "pki-control";
    const string Acp = "acp";
    const string Ftps = "ftps";
    static readonly string[] Profiles = [Acp, Ftps];
    const string Folder = StorageFileSystem.PkiDirectory;
    const string Published = Folder + "/state.json";
    const int MaximumJournal = 256;
    readonly string self = Certificate.Id(identity);
    readonly SemaphoreSlim publication = new(1);
    readonly ConcurrentDictionary<string, SslStreamCertificateContext> endpoints = new(StringComparer.Ordinal);
    volatile string? lastError;
    volatile string? trustedRoot;

    sealed record CertificateRecord(string Node, string Request, string[] Names, byte[] Csr, PntPkiLeaf Certificate,
        long Issued, bool Applied = false, string Profile = Acp, string? RootFingerprint = null, string? IssuerFingerprint = null);
    sealed record Event(long At, string Node, string Action, string Result, string? Previous = null, string? Serial = null,
        string? Profile = null);
    sealed record PublicState(string Cluster, string Coordinator, Guid Authority, long Version, string Root,
        string Issuer, string RootFingerprint, string IssuerFingerprint, string BackupPath,
        CertificateRecord[] Certificates, Event[] Journal, string? Generation = null, RootChange[]? Roots = null,
        RevokedLeaf[]? Revoked = null, RevocationList[]? Lists = null, string[]? RevokedIssuers = null,
        PkiNameRule[]? NameRules = null);
    sealed record Proof(byte[] Data, byte[] Certificate, byte[] Signature);
    sealed record Call(string Sender, string Target, Guid Authority, string Id, long Created, string Operation,
        string? File = null, string[]? Names = null, string? Profile = null, bool RotateKey = false);
    sealed record Answer(string From, string To, string Id, string? Status = null, byte[]? Data = null,
        string? TrustedRoot = null, Dictionary<string, string>? Applied = null);

    internal SslStreamCertificateContext? Endpoint => EndpointFor(Acp);

    internal SslStreamCertificateContext? EndpointFor(string profile)
    {
        return endpoints.TryGetValue(profile, out var active) && IsUsable(active)
            ? active : null;
    }
    internal string? MainCoordinator => authority.Current?.Configuration.Coordinator;

    internal async Task Run(CancellationToken token)
    {
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(8));
            do
            {
                try { lastError = null; await Reconcile(token); }
                catch (Exception error) when (!token.IsCancellationRequested && Recoverable(error))
                {
                    if (lastError != error.Message) Console.Error.WriteLine("pnt: CA: " + error.Message);
                    lastError = error.Message;
                }
            }
            while (await timer.WaitForNextTickAsync(token));
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }

    internal async Task Reconcile(CancellationToken token)
    {
        if (!storage.IsConfigured || authority.Current?.Configuration is not { } configuration ||
            db.Get("left") == "1" || db.Self()?.Removed != false) return;
        var local = Load(configuration, token);
        if (configuration.Coordinator == self && authority.SystemWrites)
        {
            if (local is null && configuration.Previous is not null)
                local = await FindSnapshot(configuration, null, token);
            await SignCertificates(configuration, local, token);
        }
        else if (!storage.AuditReadOnly)
        {
            local = await FindSnapshot(configuration, local, token) ?? local;
            if (local is not null) await Apply(local.Value.State, token);
        }
    }

    async Task SignCertificates(CoordinatorConfiguration configuration, (PublicState State, byte[] Proof)? local,
        CancellationToken token)
    {
        await publication.WaitAsync(token);
        try
        {
            void RequireAuthority() => DemandCoordinator(configuration);
            RequireAuthority();
            var state = local?.State;
            if (state is not null && state.RevokedIssuers?.Contains(state.IssuerFingerprint, StringComparer.OrdinalIgnoreCase) == true)
            {
                await Apply(state, token);
                var generation = state.IssuerFingerprint[..32].ToLowerInvariant();
                using var replacement = PntPkiAuthority.ReissueIntermediate(AuthorityDirectory(state.Generation),
                    AuthorityDirectory(generation), state.RootFingerprint);
                state = Append(state with { Generation = generation, Issuer = replacement.IssuerPem,
                    IssuerFingerprint = replacement.IssuerFingerprint, BackupPath = replacement.RootKeyPath },
                    new(App.Now, self, "issuer-replaced", replacement.IssuerFingerprint));
                await Publish(state, RequireAuthority, token);
            }
            var savedRoot = storage.ReadPkiFile(Folder + "/root.crt", token);
            var savedIssuer = storage.ReadPkiFile(Folder + "/issuer.crt", token);
            using var ca = PntPkiAuthority.Open(AuthorityDirectory(state?.Generation), state?.RootFingerprint ?? Fingerprint(savedRoot) ?? db.Get("pki:root"),
                state?.IssuerFingerprint ?? Fingerprint(savedIssuer));
            if (state is null)
            {
                state = new(configuration.Cluster, self, configuration.Revision, App.Now, ca.RootPem, ca.IssuerPem,
                    ca.RootFingerprint, ca.IssuerFingerprint, ca.RootKeyPath, [], [new(App.Now, self, "root-issued", "ready")]);
                await Publish(state, RequireAuthority, token);
            }
            else if (state.Authority != configuration.Revision || state.Coordinator != self)
            {
                state = state with { Coordinator = self, Authority = configuration.Revision, BackupPath = ca.RootKeyPath };
                state = Touch(state);
                await Publish(state, RequireAuthority, token);
            }
            var checkedCrl = EnsureIssuerCrl(state, ca, DateTimeOffset.UtcNow);
            if (checkedCrl != state)
            {
                state = checkedCrl;
                await Publish(state, RequireAuthority, token);
            }
            try
            {
                var rules = ReadNameRules();
                if (!SameNameRules(state.NameRules ?? [], rules))
                {
                    state = Touch(state with { NameRules = rules });
                    await Publish(state, RequireAuthority, token);
                }
            }
            catch (Exception error) when (!token.IsCancellationRequested && Recoverable(error)) { lastError = error.Message; }

            try { await Apply(state, token); }
            catch (Exception error) when (!token.IsCancellationRequested && Recoverable(error)) { lastError = error.Message; }
            var now = DateTimeOffset.UtcNow;
            var ready = new HashSet<string>(StringComparer.Ordinal);
            var profiles = EnabledProfiles();
            foreach (var member in configuration.Members.OrderByDescending(member => member.Node == self))
            {
                token.ThrowIfCancellationRequested();
                RequireAuthority();
                if (db.Resolve(member.Node) is not { Removed: false } node) continue;
                try
                {
                    var status = await NodeStatus(configuration, member.Node, token);
                    if (status?.TrustedRoot == state.RootFingerprint &&
                        !state.Journal.Any(entry => entry.Node == member.Node && entry.Action == "root-trusted" && entry.Result == state.RootFingerprint))
                    {
                        state = Append(state, new(App.Now, member.Node, "root-trusted", state.RootFingerprint));
                        await Publish(state, RequireAuthority, token);
                    }
                    foreach (var profile in profiles)
                    {
                        try { state = await ReconcileCertificate(configuration, state, ca, node, profile, status, now, RequireAuthority, token); }
                        catch (Exception error) when (!token.IsCancellationRequested && Recoverable(error))
                        { state = await RecordError(state, node.Id, profile, error, RequireAuthority, token); }
                    }
                    if (status?.TrustedRoot == state.RootFingerprint && profiles.All(profile => state.Certificates.Any(file =>
                            file.Node == node.Id && file.Profile == profile && CurrentIssuer(state, file) &&
                            status.Applied?.GetValueOrDefault(profile) == file.Certificate.Serial))) ready.Add(node.Id);
                }
                catch (Exception error) when (!token.IsCancellationRequested && Recoverable(error))
                { state = await RecordError(state, node.Id, null, error, RequireAuthority, token); }
            }
            if (state.Roots?.LastOrDefault() is { Retired: false } last && ready.Count == configuration.Members.Length)
            {
                state = Append(state with { Roots = [.. state.Roots[..^1], last with { Retired = true }] },
                    new(App.Now, self, "root-retired", last.Fingerprint));
                await Publish(state, RequireAuthority, token);
                await Apply(state, token);
            }
        }
        finally { publication.Release(); }
    }

    async Task<PublicState> RecordError(PublicState state, string node, string? profile, Exception error, Action requireAuthority,
        CancellationToken token)
    {
        if (state.Journal.FirstOrDefault(entry => entry.Node == node && entry.Profile == profile) is { Action: "error" } previous &&
            previous.Result == error.Message) return state;
        state = Append(state, new(App.Now, node, "error", error.Message, Profile: profile));
        await Publish(state, requireAuthority, token);
        return state;
    }

    string[] EnabledProfiles() => Profiles.Where(ProfileEnabled).ToArray();
    bool ProfileEnabled(string profile) => profile switch
    {
        Acp => db.Web()?.Enabled == true,
        Ftps => db.Ftp()?.Enabled == true,
        _ => false
    };

    async Task<PublicState> ReconcileCertificate(CoordinatorConfiguration configuration, PublicState state, PntPkiAuthority ca,
        Node node, string profile, Answer? status, DateTimeOffset now, Action requireAuthority, CancellationToken token)
    {
        var previous = state.Certificates.SingleOrDefault(certificate => certificate.Node == node.Id && certificate.Profile == profile);
        var extra = state.NameRules?.SingleOrDefault(rule => rule.Node == node.Id && rule.Profile == profile)?.Names ?? [];
        var names = PntPkiCrypto.NormalizeNames(Names(node).Concat(extra));
        if (names.Length > 12) throw new InvalidDataException("Слишком много адресов для сертификата ЦС PNT.");
        var revoked = previous is not null && IsRevoked(state, previous);
        if (previous is not null && !revoked && CurrentIssuer(state, previous) &&
            previous.Names.SequenceEqual(names) && previous.Certificate.NotAfter > now.AddDays(15))
        {
            if (!previous.Applied && status?.Applied?.GetValueOrDefault(profile) == previous.Certificate.Serial)
            {
                state = Replace(state, previous with { Applied = true }, new(App.Now, node.Id, "applied", "ready",
                    Serial: previous.Certificate.Serial, Profile: profile));
                await Publish(state, requireAuthority, token);
            }
            return state;
        }
        if (state.RevokedIssuers?.Contains(state.IssuerFingerprint, StringComparer.OrdinalIgnoreCase) == true) return state;
        var rotateKey = revoked || previous is not null && state.Roots?.LastOrDefault()?.Compromised == true &&
            !string.Equals(previous.RootFingerprint, state.RootFingerprint, StringComparison.OrdinalIgnoreCase);
        var requestId = RequestId(configuration, node.Id, profile, state.IssuerFingerprint, previous?.Certificate.Serial, names);
        var csr = await ObtainCsr(configuration, node.Id, profile, requestId, names, rotateKey, token);
        if (csr is null) return state;
        var requestPath = CsrPath(node.Id, requestId);
        await storage.WritePkiFile(requestPath, csr, token, requireAuthority);
        var request = storage.ReadPkiFile(requestPath, token) ?? throw new IOException("Запрос CSR пока недоступен в PNT Storage.");
        var issued = ca.Issue(node.Id, profile, request, names, now);
        requireAuthority();
        var item = new CertificateRecord(node.Id, requestId, names, request, issued, App.Now, Profile: profile,
            RootFingerprint: state.RootFingerprint, IssuerFingerprint: state.IssuerFingerprint);
        var action = previous is null ? "issued" : !revoked && CurrentIssuer(state, previous) && names.SequenceEqual(previous.Names)
            ? "renewed" : "reissued";
        state = Replace(state, item, new(App.Now, node.Id, action, "ready", previous?.Certificate.Serial, issued.Serial, profile));
        await Publish(state, requireAuthority, token);
        if (node.Id == self)
        {
            try { await Apply(state, token); }
            catch (Exception error) when (!token.IsCancellationRequested && Recoverable(error)) { lastError = error.Message; }
        }
        return state;
    }

    void DemandCoordinator(CoordinatorConfiguration expected)
    {
        if (!authority.SystemWrites || authority.Current?.Configuration is not { } now ||
            now.Coordinator != self || now.Revision != expected.Revision)
            throw new UnauthorizedAccessException("Глобальные полномочия ЦС PNT изменились.");
    }

    string[] Names(Node node)
    {
        var names = new List<string> { "localhost", "127.0.0.1", "::1" };
        if (IPAddress.TryParse(node.Ip, out var address) && !address.Equals(IPAddress.Any) && !address.Equals(IPAddress.IPv6Any))
            names.Add(address.ToString());
        if (db.TapConfig() is { Enabled: true } tap && db.TapPool()?.Octets.TryGetValue(node.Id, out var octet) == true)
            names.Add(TapControl.Address(tap.Subnet, octet).ToString());
        return PntPkiCrypto.NormalizeNames(names).ToArray();
    }

    static string RequestId(CoordinatorConfiguration authority, string node, string profile, string issuer, string? previous, string[] names) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes($"{authority.Revision:N}/{node}/{profile}/{issuer}/{previous}/{string.Join(',', names)}")))[..32];

    static bool IsId(string? value, int length) => value?.Length == length && value.All(character => character is >= '0' and <= '9' or >= 'a' and <= 'f');
    static string CsrPath(string node, string request) => IsId(node, 16) && IsId(request, 32)
        ? $"{Folder}/requests/{node}/{request}.csr" : throw new ArgumentException("Неверный ID запроса ЦС PNT.");
    static string IssuedPath(string node, string profile) => IsId(node, 16) && Profiles.Contains(profile)
        ? $"{Folder}/issued/{node}/{profile}.crt" : throw new ArgumentException("Неверный узел или профиль ЦС PNT.");

    async Task<byte[]> PrepareCsr(string request, string profile, string[] names, bool rotateKey, CancellationToken token)
    {
        var normalized = PntPkiCrypto.NormalizeNames(names);
        if (db.Self() is not { Removed: false } local || !ProfileEnabled(profile) ||
            !Names(local).All(name => normalized.Contains(name, StringComparer.Ordinal)))
            throw new UnauthorizedAccessException("Назначение HTTPS или адреса сертификата не подтверждены узлом.");
        var path = CsrPath(self, request);
        if (storage.ReadPkiFile(path, token) is { } current) return current;
        var csr = PntPkiCrypto.CreateRequest(dataDirectory, self, profile, normalized, rotateKey);
        await storage.WritePkiFile(path, csr, token);
        return csr;
    }

    async Task<byte[]?> ObtainCsr(CoordinatorConfiguration configuration, string node, string profile, string request, string[] names,
        bool rotateKey, CancellationToken token)
    {
        if (node == self) return await PrepareCsr(request, profile, names, rotateKey, token);
        var ready = await Send(configuration, node, "prepare", request, names, token, profile, rotateKey);
        if (ready?.Status != "ready") return null;
        return (await Send(configuration, node, "request-file", request, null, token))?.Data;
    }

    Task<Answer?> NodeStatus(CoordinatorConfiguration configuration, string node, CancellationToken token) => node == self
        ? Task.FromResult<Answer?>(new(self, self, "", TrustedRoot: trustedRoot, Applied: ActiveSerials()))
        : Send(configuration, node, "status", null, null, token);

    static PublicState Touch(PublicState state) => state with { Version = Math.Max(App.Now, state.Version + 1) };
    static PublicState Append(PublicState state, Event item) => Touch(state with { Journal = [item, .. state.Journal.Take(MaximumJournal - 1)] });
    static PublicState Replace(PublicState state, CertificateRecord certificate, Event item) => Append(state with
        { Certificates = [.. state.Certificates.Where(previous => previous.Node != certificate.Node || previous.Profile != certificate.Profile), certificate] }, item);

    Dictionary<string, string> ActiveSerials() => Profiles.Select(profile => (Profile: profile, Context: EndpointFor(profile)))
        .Where(item => item.Context is not null).ToDictionary(item => item.Profile, item => item.Context!.TargetCertificate.SerialNumber);

    async Task Apply(PublicState state, CancellationToken token)
    {
        certificatePolicy = state;
        if (state.Roots?.LastOrDefault() is { Retired: true, Compromised: true }) await RetireTrust(state, token);
        if (trustedRoot != state.RootFingerprint)
        {
            var install = installTrust ?? PntPkiTrust.InstallRoot;
            await install(state.Root, state.RootFingerprint, token);
            trustedRoot = state.RootFingerprint;
        }
        foreach (var profile in Profiles)
        {
            var item = state.Certificates.SingleOrDefault(certificate => certificate.Node == self && certificate.Profile == profile);
            var authorityForLeaf = item is null ? null : ChainFor(state, item);
            if (!ProfileEnabled(profile) || item is null || IsRevoked(state, item) || authorityForLeaf is null)
            {
                endpoints.TryRemove(profile, out _);
                continue;
            }
            if (EndpointFor(profile)?.TargetCertificate.SerialNumber == item.Certificate.Serial || db.Self() is not { Removed: false }) continue;
            var chain = authorityForLeaf.Value;
            endpoints[profile] = PntPkiCrypto.OpenEndpoint(dataDirectory, self, profile, item.Certificate, chain.Root, chain.Issuer,
                chain.Fingerprint, item.Names, DateTimeOffset.UtcNow);
        }
        await RetireTrust(state, token);
    }

    static bool Recoverable(Exception error) => error is IOException or InvalidDataException or UnauthorizedAccessException or CryptographicException
        or SocketException or AuthenticationException or TimeoutException or JsonException or ArgumentException or OperationCanceledException
        or PlatformNotSupportedException;
}
