using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Pnt.Core;
using Pnt.Storage;
using Pnt.Transport;
using Pnt.Update;

namespace Pnt.Cluster;

internal sealed record CoordinatorPresence(string Cluster, Guid Revision, string Node, string Coordinator, string Challenge);
internal sealed record SignedCoordinatorPresence(CoordinatorPresence Presence, byte[] Certificate, byte[] Signature);
internal sealed record SignedUpdateHistoryTransfer(CoordinatorUpdateHistory History, byte[] Signature);

internal sealed partial class CoordinatorTopology(Store db, X509Certificate2 identity)
{
    internal const string TransferRequest = "local-coordinator-transfer";
    internal const string PresenceRequest = "coordinator-presence";
    internal const string HandoffRequest = "coordinator-handoff";
    const string PresenceReply = "coordinator-presence-result";
    static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(12);
    readonly string self = Certificate.Id(identity);

    internal Message Probe(Message request, CoordinatorMigration migration)
    {
        if (migration.Current is not { Configuration: { Mode: CoordinatorState.Ready } current } latest ||
            request.Target != self || !Guid.TryParseExact(request.Name, "N", out var requested) ||
            request.Secret is not { Length: 32 } challenge || !challenge.All(char.IsAsciiHexDigitLower) ||
            !current.Members.Any(member => member.Node == request.Id) ||
            requested != current.Revision && !CoordinatorState.HasStoredAuthorityRevision(db, latest, requested))
            return new Message(PresenceReply, Id: self, RequestId: request.RequestId, Error: "Ревизия координатора не подтверждена.");

        var presence = new CoordinatorPresence(current.Cluster, current.Revision, self, current.Coordinator, challenge);
        var proof = new SignedCoordinatorPresence(presence, identity.RawData,
            CoordinatorMigration.Sign(PresenceBytes(presence), identity));
        return new Message(PresenceReply, Id: self, RequestId: request.RequestId, Coordinator: requested == current.Revision ? null : latest,
            StoreData: JsonSerializer.SerializeToElement(proof, App.Json));
    }

    internal Message ReceiveHandoff(Message request, CoordinatorMigration migration, StorageControl? storage)
    {
        if (migration.Current is not { Configuration: { Mode: CoordinatorState.Ready } current } latest ||
            request.Coordinator is not { Configuration: { } next, Authority: { Move: null, ParentMove: null, Rollout: null,
                AdminKeyPin: null, Recovery: null, Removal: null, Admission: null, Relay: null, Settings: null, Departure: null } } proof ||
            request.Target != self || next.Coordinator != self || next.Cluster != current.Cluster ||
            request.Id is not { } sourceId ||
            request.Name != next.Revision.ToString("N") ||
            request.Secret is not { Length: 32 } challenge || !challenge.All(char.IsAsciiHexDigitLower))
            return new Message(PresenceReply, Id: self, RequestId: request.RequestId, Error: "Передача полномочий не подтверждена.");
        var alreadyApplied = current.Revision == next.Revision && next.Previous == current.Previous &&
            current.Previous is { } previous && CoordinatorState.HasAuthorityRevision(latest, current.Cluster, previous, sourceId);
        if (!alreadyApplied && (next.Previous != current.Revision || sourceId != current.Coordinator))
            return new Message(PresenceReply, Id: self, RequestId: request.RequestId, Error: "Передача полномочий не подтверждена.");
        if (request.CoordinatorTapMap is { } tap)
            CoordinatorTap.Accept(db, tap);
        if (!alreadyApplied) migration.Accept(proof, storage);
        if (migration.Current?.Configuration.Revision == next.Revision &&
            ReadUpdateHistory(request.StoreData) is { History: { } history } handoff &&
            current.Members.FirstOrDefault(member => member.Node == sourceId) is { } source &&
            CoordinatorRolloutRuntime.ValidHandoffHistory(history) &&
            CoordinatorMigration.Verify(UpdateHistoryBytes(next, history), source.Node, source.Fingerprint,
                alreadyApplied ? latest.Certificate : proof.Certificate, handoff.Signature))
            db.WriteCoordinatorMetadata((read, write) =>
            {
                CoordinatorRolloutRuntime.ImportHistory(read, write, history);
                return true;
            });
        return Probe(request, migration);
    }

    internal async Task<(string Node, bool? Confirmed)> Transfer(string target, CoordinatorMigration migration, RouteTransport routing,
        CancellationToken token)
    {
        if (migration.Current?.Configuration is not { Mode: CoordinatorState.Ready } current ||
            current.Coordinator != self || !migration.SystemWrites)
            throw new UnauthorizedAccessException("Полномочия передаёт действующий координатор.");
        var node = db.Resolve(target) ?? throw new IOException("Узел не найден.");
        var member = current.Members.FirstOrDefault(entry => entry.Node == node.Id && entry.Fingerprint == node.Cert);
        if (node.Id == self || member is null || member.Parent is not null)
            throw new ArgumentException("Для передачи полномочий выберите другой родительский или независимый узел.");
        if (!await Confirm(current, member, routing, token))
            throw new IOException("Преемник не подтвердил доступность и текущую ревизию координатора.");
        if (CoordinatorUpdateState.BlocksClusterChanges(db))
        {
            CoordinatorRolloutHandoffState.Request(db, identity, current.Revision, member.Node);
            return (member.Node, null);
        }
        var next = migration.Transfer(current.Revision, member.Node);
        var tap = CoordinatorTap.Published(db, current);
        var confirmed = await Confirm(next.Configuration, member, routing, token, next, tap) ||
            await Confirm(next.Configuration, member, routing, token);
        return (member.Node, confirmed);
    }

    internal async Task<bool> Confirm(CoordinatorConfiguration state, CoordinatorMember member, RouteTransport routing,
        CancellationToken token, SignedCoordinatorConfiguration? handoff = null, SignedCoordinatorTap? tap = null,
        Action<SignedCoordinatorConfiguration>? observeNewer = null)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(ProbeTimeout);
        try
        {
            var challenge = Guid.NewGuid().ToString("N");
            using var peer = await routing.Connect(member.Node, cancellation: budget.Token);
            JsonElement? history = null;
            if (handoff is not null && CoordinatorRolloutRuntime.HandoffHistory(db.Get) is { } updateHistory)
                history = JsonSerializer.SerializeToElement(new SignedUpdateHistoryTransfer(updateHistory,
                    CoordinatorMigration.Sign(UpdateHistoryBytes(handoff.Configuration, updateHistory), identity)), App.Json);
            var request = await RouteTransport.SendTask(peer, new Message(handoff is null ? PresenceRequest : HandoffRequest,
                Id: self, Target: member.Node, Name: state.Revision.ToString("N"), Secret: challenge,
                Coordinator: handoff, CoordinatorTapMap: tap, StoreData: history)).WaitAsync(budget.Token);
            var reply = await RouteTransport.ReadResult(peer, request.RequestId, TimeSpan.FromSeconds(8), budget.Token);
            if (reply.Type != PresenceReply || reply.Id != member.Node || reply.Error is not null ||
                reply.StoreData?.Deserialize<SignedCoordinatorPresence>(App.Json) is not { } proof) return false;

            var expected = new CoordinatorPresence(state.Cluster, state.Revision, member.Node, state.Coordinator, challenge);
            SignedCoordinatorConfiguration? matched = null;
            if (observeNewer is not null && reply.Coordinator is { Configuration: { } next } authority &&
                next.Sequence > state.Sequence && CoordinatorState.HasAuthorityRevision(authority, state.Cluster, state.Revision, state.Coordinator))
            {
                expected = expected with { Revision = next.Revision, Coordinator = next.Coordinator };
                matched = authority;
            }
            if (proof.Presence != expected || !CoordinatorMigration.Verify(PresenceBytes(expected), member.Node,
                member.Fingerprint, proof.Certificate, proof.Signature)) return false;
            if (matched is not null) observeNewer?.Invoke(matched);
            return true;
        }
        catch (Exception error) when (!token.IsCancellationRequested && error is IOException or System.Net.Sockets.SocketException or
            AuthenticationException or OperationCanceledException or TimeoutException or JsonException or ArgumentException)
        {
            return false;
        }
    }

    internal static byte[] UpdateHistoryBytes(CoordinatorConfiguration next, CoordinatorUpdateHistory history) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-update-history-v1", next.Cluster,
            next.Previous, next.Revision, next.Coordinator, History = history }, App.Json);

    static SignedUpdateHistoryTransfer? ReadUpdateHistory(JsonElement? value)
    {
        try { return value?.Deserialize<SignedUpdateHistoryTransfer>(App.Json); }
        catch (JsonException) { return null; }
    }

    internal async Task Run(CoordinatorMigration migration, StorageControl? storage, RouteTransport routing, CancellationToken token)
    {
        Guid? baseline = null;
        var failed = 0;
        string[] last = [];
        try
        {
            while (!token.IsCancellationRequested)
            {
                try
                {
                    if (migration.Current?.Configuration is { Mode: CoordinatorState.Ready } state)
                    {
                        if (baseline != state.Revision)
                        {
                            baseline = state.Revision;
                            failed = 0;
                            last = [];
                        }
                        var coordinator = state.Members.Single(member => member.Node == state.Coordinator);
                        void Newer(SignedCoordinatorConfiguration latest) => migration.Accept(latest, storage);
                        if (state.Coordinator == self || await Confirm(state, coordinator, routing, token, observeNewer: Newer))
                        {
                            if (failed != 0 || CoordinatorPartitionState.Load(db) is not null)
                                CoordinatorPartitionState.Observe(db, identity, new[] { self, state.Coordinator }.Distinct().ToArray(),
                                    expectedRevision: state.Revision);
                            failed = 0;
                            last = [];
                            if (migration.Current?.Configuration.Revision == state.Revision)
                            {
                                await ReportPartition(state, coordinator, routing, token);
                                await ReportPartitionRelay(state, coordinator, migration, routing, token);
                                if (migration.Current?.Configuration.Revision == state.Revision)
                                    await ReportPartitionRank(state, coordinator, migration, routing, token);
                                if (migration.Current?.Configuration.Revision == state.Revision)
                                    await ReportPartitionSettings(state, coordinator, migration, routing, token);
                            }
                        }
                        else if (++failed >= 3)
                        {
                            var reachable = await Survey(state, routing, token, Newer);
                            if (last.SequenceEqual(reachable) && migration.Current?.Configuration.Revision == state.Revision)
                            {
                                var snapshot = CoordinatorPartitionState.Load(db)?.Observation.Revision != state.Revision && storage?.IsConfigured == true
                                    ? storage.CoordinatorCheckpoint(token) : null;
                                CoordinatorPartitionState.Observe(db, identity, reachable, snapshot, state.Revision);
                                CoordinatorPartitionSettings.RefreshScope(db, identity);
                            }
                            last = reachable;
                        }
                    }
                }
                catch (Exception error) when (!token.IsCancellationRequested)
                { Console.Error.WriteLine("pnt: определение координатора части: " + error.GetBaseException().Message); }
                await Task.Delay(TimeSpan.FromSeconds(5), token);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }

    async Task<string[]> Survey(CoordinatorConfiguration state, RouteTransport routing, CancellationToken token,
        Action<SignedCoordinatorConfiguration> observeNewer)
    {
        // An incomplete round does not count as a failed connection to every untested node.
        const int parallelism = 8;
        var rounds = (state.Members.Length - 1 + parallelism - 1) / parallelism;
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(ProbeTimeout * rounds + TimeSpan.FromSeconds(10));
        using var parallel = new SemaphoreSlim(parallelism);
        var observations = await Task.WhenAll(state.Members.Where(member => member.Node != self).Select(async member =>
        {
            await parallel.WaitAsync(budget.Token);
            try { return (member.Node, Available: await Confirm(state, member, routing, budget.Token, observeNewer: observeNewer)); }
            finally { parallel.Release(); }
        }));
        return observations.Where(result => result.Available).Select(result => result.Node).Append(self)
            .Order(StringComparer.Ordinal).ToArray();
    }

    static byte[] PresenceBytes(CoordinatorPresence presence) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-presence-v1", Presence = presence }, App.Json);
}
