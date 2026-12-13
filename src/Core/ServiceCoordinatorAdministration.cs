using System.Collections.Concurrent;
using System.Text.Json;
using Pnt.Cluster;
using Pnt.Transport;

namespace Pnt.Core;

sealed partial class Service
{
    readonly ConcurrentDictionary<RevocableTraffic, byte> revocableTraffic = new();

    IDisposable TrackTraffic(Stream stream, string[] nodes)
    {
        var tracked = new RevocableTraffic(revocableTraffic, stream, nodes);
        revocableTraffic.TryAdd(tracked, 0);
        return tracked;
    }

    sealed class RevocableTraffic(ConcurrentDictionary<RevocableTraffic, byte> active, Stream stream, string[] nodes) : IDisposable
    {
        internal void CloseFor(string node)
        {
            if (nodes.Contains(node, StringComparer.Ordinal)) stream.Dispose();
        }

        public void Dispose() => active.TryRemove(this, out _);
    }

    void ApplyRevocations(IEnumerable<SignedCoordinatorRevocation> incoming, IReadOnlyList<Node>? signedAdmissions = null)
    {
        foreach (var signed in CoordinatorRevocations.Apply(db, incoming, signedAdmissions))
        {
            var decision = signed.Decision;
            foreach (var session in revocableTraffic.Keys)
            {
                try { session.CloseFor(decision.Node); }
                catch (Exception error) when (error is ObjectDisposedException or IOException) { }
            }
            MultiplexPool.ClosePeer(id, decision.Fingerprint);
        }
    }

    Message AdministerCoordinator(Message request)
    {
        try
        {
            if (Storage?.HasLocalAuthority(request.Secret) != true)
                throw new UnauthorizedAccessException("Команда требует локальных прав администратора PNT.");
            if (Migration?.Current?.Configuration is not { Mode: CoordinatorState.Ready } current)
                throw new IOException("Подписанная конфигурация координатора PNT ещё не готова.");
            if (request.Type == CoordinatorAdministration.PinRequest)
            {
                var key = request.StoreData?.Deserialize<string>(App.Json);
                if (key is null) throw new ArgumentException("Укажите публичный ключ администратора.");
                CoordinatorState.PinAdministratorKey(db, cert, current.Revision, key);
                Migration.Refresh();
            }
            else if (request.Type == CoordinatorAdministration.RecoveryRequest)
            {
                if (request.StoreData?.Deserialize<SignedCoordinatorRecovery>(App.Json) is not { Decision: { } recovery } signed ||
                    !CoordinatorRecovery.Verify(signed, current.AdministratorKey) || recovery.Successor != id ||
                    (recovery.Revision != current.Revision && (recovery.Previous != current.Revision ||
                        recovery.Revocation.Decision.Node != current.Coordinator)))
                    throw new UnauthorizedAccessException("Документ восстановления не назначает этот узел из действующей конфигурации PNT.");
                ApplyRevocations([recovery.Revocation]);
                CoordinatorState.RecoverCoordinator(db, cert, signed);
                Migration.Refresh();
            }
            else if (request.Type == CoordinatorAdministration.RemoveRequest)
            {
                var member = db.Nodes().FirstOrDefault(value => value.Id == request.Target);
                var revoked = member is null ? null : CoordinatorRevocations.Load(db).FirstOrDefault(value =>
                    value.Decision.Node == member.Id && value.Decision.Fingerprint == member.Cert);
                if (revoked is null) throw new ArgumentException("Укажите ID участника с применённым подписанным отзывом.");
                CoordinatorState.RemoveRevokedMember(db, cert, current.Revision, revoked);
                Migration.Refresh();
            }
            else
            {
                if (request.StoreData?.Deserialize<SignedCoordinatorRevocation>(App.Json) is not { Decision: { Node: not null } decision } signed ||
                    db.Nodes().FirstOrDefault(node => node.Id == decision.Node) is not { } node ||
                    !CoordinatorRevocation.Verify(signed, current.AdministratorKey, current.Cluster, node.Id, node.Cert))
                    throw new UnauthorizedAccessException("Отзыв не подтверждён закреплённым ключом администратора для этого узла.");
                if (node.Id == id) throw new IOException("Передайте подписанный отзыв с другого действующего узла PNT.");
                ApplyRevocations([signed]);
            }
            return new Message(request.Type, Id: id);
        }
        catch (Exception error) when (error is IOException or ArgumentException or InvalidOperationException or UnauthorizedAccessException or JsonException)
        { return new Message(request.Type, Error: error.GetBaseException().Message); }
    }
}
