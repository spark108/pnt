using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Pnt.Transport;

namespace Pnt.Pki;

internal sealed partial class PkiService
{
    sealed record RootChange(string Fingerprint, string Root, string Next, bool Compromised, bool Retired, string? Generation = null);
    sealed record RevokedLeaf(CertificateRecord Certificate, long At, string Root);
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
        var previous = new RootChange(state.RootFingerprint, state.Root, ca.RootFingerprint, compromised, compromised, state.Generation);
        var next = Append(state with
        {
            Generation = generation, Root = ca.RootPem, RootFingerprint = ca.RootFingerprint,
            BackupPath = ca.RootKeyPath, Roots = [.. state.Roots ?? [], previous]
        }, new(App.Now, self, compromised ? "root-compromised" : "root-rotating", ca.RootFingerprint));
        return EnsureRootCrl(next, ca, now);
    }

    PublicState RevokeLeaf(PublicState state, string node, string profile, DateTimeOffset now)
    {
        var target = state.Certificates.SingleOrDefault(file => file.Node == node && file.Profile == profile)
            ?? throw new InvalidOperationException("Сертификат для узла и профиля не найден.");
        if (IsRevoked(state, target)) return state;
        var root = RootFor(state, target) ?? throw new InvalidOperationException("Издатель сертификата уже выведен из эксплуатации.");
        var updated = Append(state with { Revoked = [.. state.Revoked ?? [], new(target, now.ToUnixTimeMilliseconds(), root.Fingerprint)] },
            new(App.Now, node, "revoked", "key-compromise", target.Certificate.Serial, Profile: profile));
        using var ca = PntPkiAuthority.Open(AuthorityDirectory(root.Generation), root.Fingerprint);
        return EnsureRootCrl(updated, ca, now, force: true);
    }

    static PublicState EnsureRootCrl(PublicState state, PntPkiAuthority ca, DateTimeOffset now, bool force = false)
    {
        var root = ca.RootFingerprint;
        var previous = state.Lists?.SingleOrDefault(list => SameFingerprint(list.Signer, root));
        if (!force && previous is not null && previous.NextUpdate > now.AddDays(1)) return state;
        var number = (previous?.Number ?? 0) + 1;
        var nextUpdate = now.AddDays(7);
        if (nextUpdate > ca.RootNotAfter) nextUpdate = ca.RootNotAfter;
        var revoked = (state.Revoked ?? []).Where(item => SameFingerprint(item.Root, root) &&
            item.Certificate.IssuerFingerprint is null && item.Certificate.Certificate.NotAfter > now)
            .Select(item => new PntPkiRevocation(item.Certificate.Certificate.Serial,
                DateTimeOffset.FromUnixTimeMilliseconds(item.At), X509RevocationReason.KeyCompromise));
        var list = new RevocationList(root, ca.BuildRootCrl(revoked, number, now, nextUpdate), number, nextUpdate);
        return Touch(state with { Lists = [.. (state.Lists ?? []).Where(item => !SameFingerprint(item.Signer, root)), list] });
    }

    static bool SameFingerprint(string? first, string? second) => string.Equals(first, second, StringComparison.OrdinalIgnoreCase);

    static bool SignedByCurrentRoot(PublicState state, CertificateRecord file) =>
        file.IssuerFingerprint is null && SameFingerprint(file.RootFingerprint, state.RootFingerprint);

    static bool IsRevoked(PublicState state, CertificateRecord file) =>
        state.Revoked?.Any(item => item.Certificate.Certificate.Serial == file.Certificate.Serial &&
            SameFingerprint(item.Root, file.RootFingerprint)) == true ||
        state.Roots?.Any(root => root.Retired && SameFingerprint(root.Fingerprint, file.RootFingerprint)) == true;

    static (string Pem, string Fingerprint, string? Generation)? RootFor(PublicState state, CertificateRecord file)
    {
        // Legacy snapshots may contain leaves issued by an intermediate. Reconciliation replaces those leaves.
        if (file.IssuerFingerprint is not null) return null;
        if (SignedByCurrentRoot(state, file)) return (state.Root, state.RootFingerprint, state.Generation);
        var previous = state.Roots?.FirstOrDefault(root => !root.Retired && SameFingerprint(root.Fingerprint, file.RootFingerprint));
        return previous is null ? null : (previous.Root, previous.Fingerprint, previous.Generation);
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
        if (certificatePolicy is not { } state || !endpointRoots.TryGetValue(context, out var signingRoot)) return false;
        var leaf = context.TargetCertificate;
        return leaf.NotAfter.ToUniversalTime() > DateTime.UtcNow &&
            (SameFingerprint(state.RootFingerprint, signingRoot.Fingerprint) ||
                state.Roots?.Any(root => !root.Retired && SameFingerprint(root.Fingerprint, signingRoot.Fingerprint)) == true) &&
            state.Revoked?.Any(item => item.Certificate.Certificate.Serial == leaf.SerialNumber &&
                SameFingerprint(item.Root, signingRoot.Fingerprint)) != true;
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
