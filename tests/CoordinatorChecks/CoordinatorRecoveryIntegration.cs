using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Pnt;

static partial class CoordinatorChecks
{
    static async Task CheckRecoverySync(string directory)
    {
        using var predecessor = Certificate.Load(Path.Combine(directory, "recovery-sync-predecessor.pfx"));
        using var successor = Certificate.Load(Path.Combine(directory, "recovery-sync-successor.pfx"));
        using var observer = Certificate.Load(Path.Combine(directory, "recovery-sync-observer.pfx"));
        var oldId = Certificate.Id(predecessor);
        var successorId = Certificate.Id(successor);
        var observerId = Certificate.Id(observer);
        X509Certificate2[] peers = [predecessor, successor, observer];
        using var before = Create(Path.Combine(directory, "recovery-sync-predecessor.db"), predecessor, peers);
        using var after = Create(Path.Combine(directory, "recovery-sync-successor.db"), successor, peers);
        using var watching = Create(Path.Combine(directory, "recovery-sync-observer.db"), observer, peers);
        var audit = CoordinatorState.Bootstrap(before, predecessor, Release);
        CoordinatorState.Activate(before);
        foreach (var node in new[] { after, watching })
        {
            CoordinatorState.Import(node, audit, oldId);
            CoordinatorState.Activate(node);
        }
        var ready = CoordinatorState.Complete(before, predecessor, audit.Configuration.Revision);
        Require(CoordinatorState.Accept(after, ready) && CoordinatorState.Accept(watching, ready), "Participants could not pin the original authority");
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pin = CoordinatorState.PinAdministratorKey(before, predecessor, ready.Configuration.Revision,
            Convert.ToBase64String(key.ExportSubjectPublicKeyInfo()));
        Require(CoordinatorState.Accept(after, pin), "Recovery target could not pin the administrator but observer should still be behind");
        var revoke = CoordinatorRevocation.Sign(new(pin.Configuration.Cluster, Guid.NewGuid(), oldId, Certificate.Fingerprint(predecessor)), key);
        var decision = CoordinatorRecovery.Sign(new(pin.Configuration.Cluster, pin.Configuration.Revision, Guid.NewGuid(), successorId,
            Certificate.Fingerprint(successor), revoke), key);
        Require(CoordinatorRevocations.Apply(after, [revoke]).Length == 1, "Administrator revocation did not reach the successor");
        var recovered = CoordinatorState.RecoverCoordinator(after, successor, decision);
        var observing = new CoordinatorMigration(watching, observer);
        observing.Start();
        var service = new Service(watching, observer, 0) { Migration = observing, Topology = new(watching, observer) };
        try
        {
            var reply = await ProbeThroughLoopback(service, successor, observer,
                new Message("sync", Id: successorId, Target: observerId, Coordinator: recovered));
            Require(reply.Type == "sync" && observing.Current?.Configuration.Coordinator == successorId &&
                observing.Current.Configuration.Revision == recovered.Configuration.Revision &&
                CoordinatorRevocations.Contains(watching, oldId, Certificate.Fingerprint(predecessor)) && watching.Resolve(oldId) is null &&
                !observing.SystemWrites, "Sync did not apply the pin, embedded revocation and recovery in that order");
        }
        finally
        {
            service.Stop();
            MultiplexPool.CloseLocal(observerId);
        }
        Console.WriteLine("PASS: recovery sync applies administrator trust and revocation before importing the successor");
    }
}
