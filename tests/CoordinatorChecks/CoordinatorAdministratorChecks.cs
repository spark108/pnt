using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Pnt;

static partial class CoordinatorChecks
{
    static void CheckAdministratorKey(string directory)
    {
        using var owner = Certificate.Load(Path.Combine(directory, "admin-pin-owner.pfx"));
        using var successor = Certificate.Load(Path.Combine(directory, "admin-pin-successor.pfx"));
        using var observer = Certificate.Load(Path.Combine(directory, "admin-pin-observer.pfx"));
        using var administrator = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var anotherAdministrator = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var wrongCurve = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var ownerId = Certificate.Id(owner);
        var successorId = Certificate.Id(successor);
        var key = Convert.ToBase64String(administrator.ExportSubjectPublicKeyInfo());
        var other = Convert.ToBase64String(anotherAdministrator.ExportSubjectPublicKeyInfo());
        X509Certificate2[] members = [owner, successor, observer];
        using var coordinator = Create(Path.Combine(directory, "admin-pin-owner.db"), owner, members);
        using var follower = Create(Path.Combine(directory, "admin-pin-successor.db"), successor, members);
        using var lagging = Create(Path.Combine(directory, "admin-pin-observer.db"), observer, members);
        using var revoked = Create(Path.Combine(directory, "admin-pin-revoked.db"), owner, members);
        var audit = CoordinatorState.Bootstrap(coordinator, owner, Release);
        CoordinatorState.Activate(coordinator);
        foreach (var node in new[] { follower, lagging, revoked })
        {
            CoordinatorState.Import(node, audit, ownerId);
            CoordinatorState.Activate(node);
        }
        Reject<InvalidOperationException>(() => CoordinatorState.PinAdministratorKey(coordinator, owner, audit.Configuration.Revision, key),
            "Audit could pin a permanent administrative key");
        var ready = CoordinatorState.Complete(coordinator, owner, audit.Configuration.Revision);
        Require(!JsonSerializer.Serialize(ready, App.Json).Contains("administratorKey", StringComparison.Ordinal) &&
            CoordinatorState.Accept(follower, ready), "An unset key changed legacy signatures or serialization");
        Reject<ArgumentException>(() => CoordinatorState.PinAdministratorKey(coordinator, owner, ready.Configuration.Revision, key + "\n"),
            "A noncanonical Base64 encoding was accepted");
        Reject<ArgumentException>(() => CoordinatorState.PinAdministratorKey(coordinator, owner, ready.Configuration.Revision,
            Convert.ToBase64String(wrongCurve.ExportSubjectPublicKeyInfo())), "The administrative trust root accepted a different curve");
        Reject<UnauthorizedAccessException>(() => CoordinatorState.PinAdministratorKey(follower, successor, ready.Configuration.Revision, key),
            "An ordinary member installed an administrative key");

        var pinned = CoordinatorState.PinAdministratorKey(coordinator, owner, ready.Configuration.Revision, key);
        var revision = pinned.Configuration.Revision;
        Require(pinned.Configuration.AdministratorKey == key && pinned.Authority?.AdminKeyPin == key &&
            pinned.Configuration.Members.SequenceEqual(ready.Configuration.Members) &&
            !CoordinatorState.Accept(follower, pinned with { Configuration = pinned.Configuration with { AdministratorKey = other } }) &&
            !CoordinatorState.Accept(follower, pinned with { Authority = pinned.Authority! with { AdminKeyPin = other } }) &&
            CoordinatorState.Accept(follower, pinned) && CoordinatorState.Accept(revoked, pinned),
            "The pin was unsigned, altered the roster or could not synchronize to a pinned participant");
        Require(CoordinatorState.PinAdministratorKey(coordinator, owner, revision, key).Configuration.Revision == revision,
            "Reapplying the same public key was not idempotent");
        Reject<InvalidOperationException>(() => CoordinatorState.PinAdministratorKey(coordinator, owner, revision, other),
            "The pinned administrative key could be replaced");

        var revokedTarget = CoordinatorRevocation.Sign(new(pinned.Configuration.Cluster, Guid.NewGuid(), successorId,
            Certificate.Fingerprint(successor)), administrator);
        Require(CoordinatorRevocations.Apply(revoked, [revokedTarget]).Length == 1 && revoked.Resolve(successorId) is null,
            "A revoked successor was still available through the public node resolver");
        Reject<ArgumentException>(() => CoordinatorState.Transfer(revoked, owner, revision, successorId),
            "The signed roster allowed an ordinary transfer to a revoked successor");
        Reject<UnauthorizedAccessException>(() => CoordinatorRolloutHandoffState.Request(revoked, owner, revision, successorId),
            "The signed rollout roster allowed a handoff to a revoked successor");

        var refusal = CoordinatorRevocation.Sign(new(pinned.Configuration.Cluster, Guid.NewGuid(), ownerId,
            Certificate.Fingerprint(owner)), administrator);
        Require(CoordinatorRevocations.Apply(revoked, [refusal]).Length == 1 && CoordinatorRevocations.Apply(follower, [refusal]).Length == 1,
            "The test participants could not establish signed administrative revocation");
        Reject<UnauthorizedAccessException>(() => CoordinatorState.Transfer(revoked, owner, revision, successorId),
            "A revoked local coordinator could still change the authority chain");
        var transfer = CoordinatorState.Transfer(coordinator, owner, revision, successorId);
        Require(!CoordinatorState.Accept(follower, transfer) && transfer.Configuration.AdministratorKey == key &&
            transfer.Authority?.Steps is [{ AdminKeyPin: var historic }] && historic == key,
            "A follower accepted a fresh transition from a revoked signer or the successor lost the administrative key");
        var tampered = transfer with
        {
            Authority = transfer.Authority! with { Steps = [transfer.Authority.Steps[0] with { AdminKeyPin = other }] }
        };
        Require(CoordinatorState.AdministratorPinFromChain(lagging, tampered) is null && !CoordinatorState.Accept(lagging, tampered),
            "A first synchronization could extract a key from altered authority history");
        var prefix = CoordinatorState.AdministratorPinFromChain(lagging, transfer);
        Require(prefix is { Configuration.Revision: var prefixRevision, Authority.AdminKeyPin: var prefixKey } &&
            prefixRevision == revision && prefixKey == key &&
            CoordinatorState.Accept(lagging, prefix) && CoordinatorRevocations.Apply(lagging, [refusal]).Length == 1 &&
            !CoordinatorState.Accept(lagging, transfer) && CoordinatorState.Load(lagging)?.Configuration.AdministratorKey == key,
            "A first synchronization could not pin the key, apply the revocation and reject the untrusted tail independently");
        Console.WriteLine("PASS: one-time administrative key, legacy signature compatibility, signed propagation and revoked authority guard");
    }
}
