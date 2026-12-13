using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace Pnt;

internal sealed partial class PkiService
{
    static string? Fingerprint(byte[]? pem)
    {
        if (pem is null) return null;
        using var certificate = X509Certificate2.CreateFromPem(Encoding.UTF8.GetString(pem));
        return certificate.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant();
    }

    Proof Sign<T>(T value)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(value, App.Json);
        using var key = identity.GetECDsaPrivateKey() ?? throw new CryptographicException("Недоступен ключ узла PNT.");
        return new(bytes, identity.RawData, key.SignData(bytes, HashAlgorithmName.SHA256));
    }

    bool Verify(Proof proof, string node, CoordinatorConfiguration configuration)
    {
        if (proof.Data is not { Length: > 0 and <= StorageFileSystem.MaximumPkiFile } || proof.Signature is not { Length: > 0 and <= 256 } ||
            proof.Certificate is not { Length: > 0 and <= 4096 } ||
            configuration.Members.SingleOrDefault(member => member.Node == node) is not { } member ||
            db.Resolve(node) is not { Removed: false } peer || member.Fingerprint != peer.Cert || CoordinatorRevocations.Contains(db, peer))
            return false;
        using var certificate = X509CertificateLoader.LoadCertificate(proof.Certificate);
        if (Certificate.Id(certificate) != node || Certificate.Fingerprint(certificate) != member.Fingerprint) return false;
        using var key = certificate.GetECDsaPublicKey();
        return key?.VerifyData(proof.Data, proof.Signature, HashAlgorithmName.SHA256) == true;
    }

    PublicState Decode(byte[] bytes, CoordinatorConfiguration configuration, bool requireCoordinator)
    {
        var proof = JsonSerializer.Deserialize<Proof>(bytes, App.Json) ?? throw new InvalidDataException("Состояние ЦС PNT отсутствует.");
        var state = JsonSerializer.Deserialize<PublicState>(proof.Data, App.Json) ?? throw new InvalidDataException("Состояние ЦС PNT повреждено.");
        if (state.Cluster != configuration.Cluster || requireCoordinator && state.Coordinator != configuration.Coordinator ||
            state.Version <= 0 || !CoordinatorState.IsPkiAuthority(db, state.Authority, state.Coordinator) ||
            !Verify(proof, state.Coordinator, configuration) ||
            !string.Equals(Fingerprint(Encoding.UTF8.GetBytes(state.Root)), state.RootFingerprint, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(Fingerprint(Encoding.UTF8.GetBytes(state.Issuer)), state.IssuerFingerprint, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Подпись или корень ЦС PNT не подтверждены.");
        return state;
    }

    (PublicState State, byte[] Proof)? Load(CoordinatorConfiguration configuration, CancellationToken token)
    {
        if (storage.ReadPkiFile(Published, token) is not { } bytes) return null;
        return (Decode(bytes, configuration, requireCoordinator: false), bytes);
    }

    Task Publish(PublicState state, Action requireAuthority, CancellationToken token) => WriteSnapshot(state,
        JsonSerializer.SerializeToUtf8Bytes(Sign(state), App.Json), requireAuthority, token);

    async Task WriteSnapshot(PublicState state, byte[] proof, Action? requireAuthority, CancellationToken token)
    {
        if (db.Get("pki:root") is { } pinned && !PermitsRootChange(pinned, state))
            throw new UnauthorizedAccessException("Замена доверенного корня ЦС PNT требует отдельного решения.");
        await storage.WritePkiFile(Folder + "/root.crt", Encoding.UTF8.GetBytes(state.Root), token, requireAuthority);
        await storage.WritePkiFile(Folder + "/issuer.crt", Encoding.UTF8.GetBytes(state.Issuer), token, requireAuthority);
        foreach (var file in state.Certificates)
        {
            await storage.WritePkiFile(CsrPath(file.Node, file.Request), file.Csr, token, requireAuthority);
            await storage.WritePkiFile(IssuedPath(file.Node, file.Profile), Encoding.UTF8.GetBytes(file.Certificate.Pem), token, requireAuthority);
        }
        foreach (var list in state.Lists ?? [])
        {
            var signer = list.Signer.ToLowerInvariant();
            if (!IsId(signer, 64)) throw new InvalidDataException("Неверный отпечаток издателя списка отзыва.");
            await storage.WritePkiFile($"{Folder}/crl/{signer}.crl", Encoding.ASCII.GetBytes(list.Pem), token, requireAuthority);
        }
        await storage.WritePkiFile(Folder + "/policy.json", JsonSerializer.SerializeToUtf8Bytes(state.NameRules ?? [], App.Json), token, requireAuthority);
        await storage.WritePkiFile(Folder + "/journal.json", JsonSerializer.SerializeToUtf8Bytes(state.Journal, App.Json), token, requireAuthority);
        await storage.WritePkiFile(Published, proof, token, requireAuthority);
        if (!SameFingerprint(db.Get("pki:root"), state.RootFingerprint)) db.Set("pki:root", state.RootFingerprint);
    }

    async Task<(PublicState State, byte[] Proof)?> FindSnapshot(CoordinatorConfiguration configuration,
        (PublicState State, byte[] Proof)? local, CancellationToken token)
    {
        foreach (var member in configuration.Members.Where(member => member.Node != self)
                     .OrderByDescending(member => member.Node == configuration.Coordinator))
        {
            try
            {
                var reply = await Send(configuration, member.Node, "state", null, null, token);
                if (reply?.Data is not { } data) continue;
                var incoming = Decode(data, configuration, requireCoordinator: configuration.Coordinator != self);
                if (local is { } baseline && incoming.Version <= baseline.State.Version)
                {
                    if (member.Node == configuration.Coordinator) return local;
                    continue;
                }
                var expectedRoot = local?.State.RootFingerprint ?? Fingerprint(storage.ReadPkiFile(Folder + "/root.crt", token));
                if (expectedRoot is not null && !PermitsRootChange(expectedRoot, incoming))
                    throw new UnauthorizedAccessException("Замена доверенного корня ЦС PNT требует отдельного решения.");
                await WriteSnapshot(incoming, data, null, token);
                return (incoming, data);
            }
            catch (Exception error) when (!token.IsCancellationRequested && Recoverable(error))
            { lastError = error.Message; }
        }
        return local;
    }

    async Task<Answer?> Send(CoordinatorConfiguration configuration, string target, string operation, string? file,
        string[]? names, CancellationToken token, string? profile = null, bool rotateKey = false)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(4));
        var call = new Call(self, target, configuration.Revision, Guid.NewGuid().ToString("N"), App.Now, operation, file, names, profile, rotateKey);
        var request = new Message(Request, self, Target: target, RequestId: call.Id,
            StoreData: JsonSerializer.SerializeToElement(Sign(call), App.Json));
        Message message;
        if (sendRequest is not null) message = await sendRequest(target, request, deadline.Token);
        else
        {
            using var peer = await routes.Connect(target, cancellation: deadline.Token);
            request = await RouteTransport.SendTask(peer, request).WaitAsync(deadline.Token);
            message = await RouteTransport.ReadResult(peer, request.RequestId, TimeSpan.FromSeconds(4), deadline.Token);
        }
        if (message.Type != Request) return null;
        if (message.StoreData?.Deserialize<Proof>(App.Json) is not { } proof || !Verify(proof, target, configuration) ||
            JsonSerializer.Deserialize<Answer>(proof.Data, App.Json) is not { } reply || reply.Id != call.Id || reply.From != target || reply.To != self)
            throw new UnauthorizedAccessException("Ответ ЦС PNT не подтверждён.");
        return reply;
    }

    internal async Task<Message> Receive(Message message, CancellationToken token)
    {
        try
        {
            if (authority.Current?.Configuration is not { } configuration || message.Id is not { } sender ||
                message.StoreData?.Deserialize<Proof>(App.Json) is not { } proof || !Verify(proof, sender, configuration) ||
                JsonSerializer.Deserialize<Call>(proof.Data, App.Json) is not { } request || request.Sender != sender || request.Target != self ||
                request.Authority != configuration.Revision || !IsId(request.Id, 32) || Math.Abs((decimal)App.Now - request.Created) > 60_000 ||
                request.Operation != "state" && sender != configuration.Coordinator)
                throw new UnauthorizedAccessException("Запрос к ЦС PNT не подтверждён.");
            var reply = new Answer(self, sender, request.Id);
            switch (request.Operation)
            {
                case "state": reply = reply with { Data = Load(configuration, token)?.Proof }; break;
                case "status": reply = reply with { TrustedRoot = trustedRoot, Applied = ActiveSerials() }; break;
                case "prepare" when request.File is { } requestId && request.Profile is { } profile && request.Names is { Length: > 0 and <= 12 } names:
                    await publication.WaitAsync(token);
                    try { await PrepareCsr(requestId, profile, names, request.RotateKey, token); }
                    finally { publication.Release(); }
                    reply = reply with { Status = "ready" };
                    break;
                case "request-file" when request.File is { } file:
                    reply = reply with { Data = storage.ReadPkiFile(CsrPath(self, file), token) };
                    break;
                default: throw new ArgumentException("Операция ЦС PNT не поддерживается.");
            }
            return new(Request, self, RequestId: message.RequestId, StoreData: JsonSerializer.SerializeToElement(Sign(reply), App.Json));
        }
        catch (Exception error) when (!token.IsCancellationRequested && Recoverable(error))
        { return new("error", self, Error: error.Message, RequestId: message.RequestId); }
    }

    internal Task<JsonElement> View(CancellationToken token)
    {
        var configuration = authority.Current?.Configuration;
        var state = configuration is null ? null : Load(configuration, token)?.State;
        var now = DateTimeOffset.UtcNow;
        var view = new
        {
            coordinator = configuration?.Coordinator,
            backupPath = state?.BackupPath,
            error = lastError, rootFingerprint = state?.RootFingerprint,
            rotation = state?.Roots?.LastOrDefault() is { } change ? new
                { mode = change.Compromised ? "compromised" : "planned", phase = change.Retired ? "retired" : "distributing" } : null,
            certificates = state?.Certificates.Concat((state.Revoked ?? []).Select(item => item.Certificate))
                .DistinctBy(file => (file.Node, file.Profile, file.Certificate.Serial)).Select(file => new
            {
                node = file.Node, profile = file.Profile, purpose = file.Profile == Ftps ? "TLS сервера FTPS" : "HTTPS панели ACP", serial = file.Certificate.Serial,
                issued = DateTimeOffset.FromUnixTimeMilliseconds(file.Issued), notBefore = file.Certificate.NotBefore,
                notAfter = file.Certificate.NotAfter, status = IsRevoked(state, file) ? "revoked" : file.Certificate.NotAfter <= now ? "expired" :
                    file.Certificate.NotAfter <= now.AddDays(15) ? "expiring" : "valid", applied = file.Applied && !IsRevoked(state, file)
            }).ToArray(),
            journal = state?.Journal.Select(entry => new
            {
                at = DateTimeOffset.FromUnixTimeMilliseconds(entry.At), node = entry.Node, profile = entry.Profile,
                action = entry.Action, result = entry.Result, serial = entry.Serial, previous = entry.Previous
            }).ToArray()
        };
        return Task.FromResult(JsonSerializer.SerializeToElement(view, App.Json));
    }
}

internal static partial class CoordinatorState
{
    internal static bool IsPkiAuthority(Store db, Guid revision, string node) =>
        verified.Read(db, db.Get(Key))?.History.Any(state => state.Revision == revision && state.Coordinator == node) == true;
}
