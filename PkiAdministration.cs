using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Pnt;

internal sealed partial class PkiService
{
    sealed record RootChange(string Fingerprint, string Root, string IssuerFingerprint, string Issuer, string Next,
        bool Compromised, bool Retired, string? Generation = null);
    sealed record RevokedLeaf(CertificateRecord Certificate, long At, string Issuer, string Root);
    sealed record RevocationList(string Signer, string Pem, long Number, DateTimeOffset NextUpdate);
    volatile PublicState? certificatePolicy;

    internal async Task<JsonElement> Administer(Message message, CancellationToken token)
    {
        if (message.Name == "status") return await View(token);
        var configuration = authority.Current?.Configuration ?? throw new InvalidOperationException("Главный координатор PNT отсутствует.");
        await publication.WaitAsync(token);
        try
        {
            void RequireAuthority() => DemandCoordinator(configuration);
            RequireAuthority();
            var state = Load(configuration, token)?.State ?? throw new InvalidOperationException("ЦС PNT ещё не выпустил корень.");
            var now = DateTimeOffset.UtcNow;
            switch (message.Name)
            {
                case "revoke" when message.Target is { } node && message.Host is { } profile && Profiles.Contains(profile):
                    state = RevokeLeaf(state, node, profile, now);
                    break;
                case "import-crl" when message.StoreData?.Deserialize<byte[]>(App.Json) is { Length: > 0 and <= 1048576 } encoded:
                    state = ImportRootCrl(state, encoded, now);
                    break;
                case "rotate-root" when message.Command is "planned" or "compromised":
                    state = RotateRoot(state, message.Command == "compromised", now);
                    break;
                default: throw new ArgumentException("Неизвестная операция ЦС PNT.");
            }
            await Publish(state, RequireAuthority, token);
            try { await Apply(state, token); }
            catch (Exception error) when (!token.IsCancellationRequested && Recoverable(error)) { lastError = error.Message; }
            return await View(token);
        }
        finally { publication.Release(); }
    }

    string AuthorityDirectory(string? generation) => generation is null ? dataDirectory : IsId(generation, 32)
        ? Directory.CreateDirectory(Path.Combine(dataDirectory, "pki-generations", generation)).FullName
        : throw new InvalidDataException("Неверный каталог поколения ЦС PNT.");

    PublicState RotateRoot(PublicState state, bool compromised, DateTimeOffset now)
    {
        if (state.Roots?.LastOrDefault() is { Retired: false } pending)
        {
            if (!compromised) return state;
            return Append(state with { Roots = [.. state.Roots[..^1], pending with { Retired = true, Compromised = true }] },
                new(App.Now, self, "root-compromised", pending.Fingerprint));
        }
        var generation = Guid.NewGuid().ToString("N");
        using var ca = PntPkiAuthority.Open(AuthorityDirectory(generation));
        var previous = new RootChange(state.RootFingerprint, state.Root, state.IssuerFingerprint, state.Issuer,
            ca.RootFingerprint, compromised, compromised, state.Generation);
        var next = Append(state with
        {
            Generation = generation, Root = ca.RootPem, Issuer = ca.IssuerPem, RootFingerprint = ca.RootFingerprint,
            IssuerFingerprint = ca.IssuerFingerprint, BackupPath = ca.RootKeyPath, Roots = [.. state.Roots ?? [], previous],
            Certificates = IdentifyIssuers(state)
        }, new(App.Now, self, compromised ? "root-compromised" : "root-rotating", ca.RootFingerprint));
        return EnsureIssuerCrl(next, ca, now);
    }

    PublicState ImportRootCrl(PublicState state, byte[] encoded, DateTimeOffset now)
    {
        var list = PntPkiCrl.VerifyIssuerRevocation(encoded, state.Root, state.RootFingerprint, state.Issuer, now);
        var existing = state.Lists?.SingleOrDefault(item => SameFingerprint(item.Signer, state.RootFingerprint));
        var number = list.Number ?? 0;
        if (existing is not null && number <= existing.Number && list.Pem != existing.Pem)
            throw new InvalidDataException("Список отзыва корня PNT устарел.");
        state = SetList(state, new(state.RootFingerprint, list.Pem, number, list.NextUpdate));
        if (state.RevokedIssuers?.Contains(state.IssuerFingerprint, StringComparer.OrdinalIgnoreCase) == true) return state;
        return Append(state with
        {
            RevokedIssuers = [.. state.RevokedIssuers ?? [], state.IssuerFingerprint], Certificates = IdentifyIssuers(state)
        }, new(App.Now, self, "issuer-revoked", state.IssuerFingerprint));
    }

    PublicState RevokeLeaf(PublicState state, string node, string profile, DateTimeOffset now)
    {
        var target = state.Certificates.SingleOrDefault(file => file.Node == node && file.Profile == profile)
            ?? throw new InvalidOperationException("Сертификат для узла и профиля не найден.");
        if (IsRevoked(state, target)) return state;
        var chain = ChainFor(state, target) ?? throw new InvalidOperationException("Издатель сертификата уже выведен из эксплуатации.");
        var issuer = target.IssuerFingerprint ?? state.IssuerFingerprint;
        var generation = CurrentIssuer(state, target) ? state.Generation : state.Roots?.Single(root => SameFingerprint(root.Fingerprint, chain.Fingerprint)).Generation;
        var updated = Append(state with { Revoked = [.. state.Revoked ?? [], new(target, now.ToUnixTimeMilliseconds(), issuer, chain.Fingerprint)] },
            new(App.Now, node, "revoked", "key-compromise", target.Certificate.Serial, Profile: profile));
        using var ca = PntPkiAuthority.Open(AuthorityDirectory(generation), chain.Fingerprint, issuer);
        return EnsureIssuerCrl(updated, ca, now, force: true);
    }

    static PublicState EnsureIssuerCrl(PublicState state, PntPkiAuthority ca, DateTimeOffset now, bool force = false)
    {
        var issuer = ca.IssuerFingerprint;
        var previous = state.Lists?.SingleOrDefault(list => SameFingerprint(list.Signer, issuer));
        if (!force && previous is not null && previous.NextUpdate > now.AddDays(1)) return state;
        var number = (previous?.Number ?? 0) + 1;
        var nextUpdate = now.AddDays(7);
        var revoked = (state.Revoked ?? []).Where(item => SameFingerprint(item.Issuer, issuer) &&
            item.Certificate.Certificate.NotAfter > now).Select(item => new PntPkiRevocation(item.Certificate.Certificate.Serial,
                DateTimeOffset.FromUnixTimeMilliseconds(item.At), X509RevocationReason.KeyCompromise));
        return SetList(state, new(issuer, ca.BuildIssuerCrl(revoked, number, now, nextUpdate), number, nextUpdate));
    }

    static PublicState SetList(PublicState state, RevocationList list) => Touch(state with
        { Lists = [.. (state.Lists ?? []).Where(previous => !SameFingerprint(previous.Signer, list.Signer)), list] });

    static CertificateRecord[] IdentifyIssuers(PublicState state) => [.. state.Certificates.Select(file => file with
        { RootFingerprint = file.RootFingerprint ?? state.RootFingerprint, IssuerFingerprint = file.IssuerFingerprint ?? state.IssuerFingerprint })];

    static bool SameFingerprint(string? first, string? second) => string.Equals(first, second, StringComparison.OrdinalIgnoreCase);

    static bool CurrentIssuer(PublicState state, CertificateRecord file) => SameFingerprint(state.RootFingerprint, file.RootFingerprint ?? state.RootFingerprint) &&
        SameFingerprint(state.IssuerFingerprint, file.IssuerFingerprint ?? state.IssuerFingerprint);

    static bool IsRevoked(PublicState state, CertificateRecord file) =>
        state.RevokedIssuers?.Contains(file.IssuerFingerprint ?? state.IssuerFingerprint, StringComparer.OrdinalIgnoreCase) == true ||
        state.Revoked?.Any(item => item.Certificate.Certificate.Serial == file.Certificate.Serial &&
            SameFingerprint(item.Issuer, file.IssuerFingerprint ?? state.IssuerFingerprint)) == true ||
        state.Roots?.Any(root => root.Retired && SameFingerprint(root.Fingerprint, file.RootFingerprint)) == true;

    static (string Root, string Issuer, string Fingerprint)? ChainFor(PublicState state, CertificateRecord file)
    {
        if (CurrentIssuer(state, file)) return (state.Root, state.Issuer, state.RootFingerprint);
        var previous = state.Roots?.FirstOrDefault(root => !root.Retired &&
            SameFingerprint(root.Fingerprint, file.RootFingerprint) && SameFingerprint(root.IssuerFingerprint, file.IssuerFingerprint));
        return previous is null ? null : (previous.Root, previous.Issuer, previous.Fingerprint);
    }

    static bool PermitsRootChange(string previous, PublicState state)
    {
        var current = previous;
        foreach (var change in state.Roots ?? [])
            if (SameFingerprint(change.Fingerprint, current)) current = change.Next;
        return SameFingerprint(state.RootFingerprint, current);
    }

    internal bool IsUsable(SslStreamCertificateContext context)
    {
        if (certificatePolicy is not { } state) return false;
        var serial = context.TargetCertificate.SerialNumber;
        var issuer = context.IntermediateCertificates.Count > 0 ? PntPkiCrypto.Fingerprint(context.IntermediateCertificates[0]) : null;
        return context.TargetCertificate.NotAfter.ToUniversalTime() > DateTime.UtcNow &&
            state.Revoked?.Any(item => item.Certificate.Certificate.Serial == serial && SameFingerprint(item.Issuer, issuer)) != true &&
            state.RevokedIssuers?.Contains(issuer ?? "", StringComparer.OrdinalIgnoreCase) != true &&
            state.Roots?.Any(root => root.Retired && SameFingerprint(root.IssuerFingerprint, issuer)) != true;
    }

    async Task RetireTrust(PublicState state, CancellationToken token)
    {
        foreach (var old in (state.Roots ?? []).Where(root => root.Retired))
        {
            var key = "pki:retired:" + old.Fingerprint;
            if (db.Get(key) == "1") continue;
            try
            {
                var remove = removeTrust ?? PntPkiTrust.RemoveRoot;
                if (await remove(old.Root, old.Fingerprint, token)) db.Set(key, "1");
                else lastError = "Прежний корень PNT остаётся в доверии, которым управляет администратор системы.";
            }
            catch (Exception error) when (!token.IsCancellationRequested && Recoverable(error)) { lastError = error.Message; }
        }
    }
}
