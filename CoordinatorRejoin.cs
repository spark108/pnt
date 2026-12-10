using System.Security.Cryptography;
using System.Text.Json;

namespace Pnt;

internal sealed record CoordinatorPartitionReceipt(Guid Snapshot, Guid Revision, string Observer, string Coordinator, string Checkpoint);
internal sealed record SignedCoordinatorPartitionReceipt(CoordinatorPartitionReceipt Receipt, byte[] Certificate, byte[] Signature);

internal sealed partial class CoordinatorTopology
{
    internal const string PartitionReport = "coordinator-partition-report";
    const string PartitionReceipt = "coordinator-partition-receipt";
    const string LastReportedPartition = "coordinator:partition-reported";

    internal Message ReceivePartition(Message request, CoordinatorMigration migration)
    {
        if (migration.Current?.Configuration is not { Mode: CoordinatorState.Ready } current || current.Coordinator != self ||
            !migration.SystemWrites || request.Target != self || request.Name != current.Revision.ToString("N") ||
            request.StoreData?.Deserialize<CoordinatorPartitionProof>(App.Json) is not { } proof ||
            proof.Observation?.Observer != request.Id || !CoordinatorPartitionState.Verify(db, proof))
            return new Message(PartitionReceipt, Id: self, RequestId: request.RequestId, Error: "Снимок разделения не принят.");
        var receipt = RecordPartition(current, proof);
        var signed = new SignedCoordinatorPartitionReceipt(receipt, identity.RawData,
            CoordinatorMigration.Sign(ReceiptBytes(receipt), identity));
        return new Message(PartitionReceipt, Id: self, RequestId: request.RequestId,
            StoreData: JsonSerializer.SerializeToElement(signed, App.Json));
    }

    async Task ReportPartition(CoordinatorConfiguration state, CoordinatorMember coordinator, RouteTransport routing,
        CancellationToken token)
    {
        if (CoordinatorPartitionState.Snapshot(db) is not { } proof || CoordinatorPartitionState.Load(db) is not null) return;
        if (coordinator.Node == self)
        {
            if (!CoordinatorPartitionState.Verify(db, proof)) return;
            RecordPartition(state, proof);
        }
        else
        {
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
            budget.CancelAfter(TimeSpan.FromSeconds(12));
            using var peer = await routing.Connect(coordinator.Node, cancellation: budget.Token);
            var request = await RouteTransport.SendTask(peer, new Message(PartitionReport, Id: self, Target: coordinator.Node,
                Name: state.Revision.ToString("N"), StoreData: JsonSerializer.SerializeToElement(proof, App.Json)));
            var reply = await RouteTransport.ReadResult(peer, request.RequestId, TimeSpan.FromSeconds(8), budget.Token);
            var expected = Receipt(state, proof);
            if (reply.Type != PartitionReceipt || reply.Id != coordinator.Node || reply.Error is not null ||
                reply.StoreData?.Deserialize<SignedCoordinatorPartitionReceipt>(App.Json) is not { } signed ||
                signed.Receipt != expected || !CoordinatorMigration.Verify(ReceiptBytes(expected), coordinator.Node,
                    coordinator.Fingerprint, signed.Certificate, signed.Signature)) return;
        }
        db.RecordCoordinatorRejoin(LastReportedPartition, JsonSerializer.Serialize(proof, App.Json));
        CoordinatorPartitionState.Clear(db, proof.Observation.Id);
    }

    CoordinatorPartitionReceipt RecordPartition(CoordinatorConfiguration current, CoordinatorPartitionProof proof)
    {
        var observation = proof.Observation;
        var receipt = Receipt(current, proof);
        db.RecordCoordinatorRejoin("coordinator:partition-report:" + observation.Observer,
            JsonSerializer.Serialize(new { observation.Id, observation.Revision, observation.Observer,
                observation.Candidate, observation.Reachable, observation.Started, observation.StorageSnapshot,
                receipt.Checkpoint }, App.Json));
        return receipt;
    }

    static CoordinatorPartitionReceipt Receipt(CoordinatorConfiguration current, CoordinatorPartitionProof proof) =>
        new(proof.Observation.Id, current.Revision, proof.Observation.Observer, current.Coordinator,
            Convert.ToHexStringLower(SHA256.HashData(proof.Signature)));

    static byte[] ReceiptBytes(CoordinatorPartitionReceipt receipt) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-partition-receipt-v1", Receipt = receipt }, App.Json);
}

sealed partial class Store
{
    internal bool RecordCoordinatorRejoin(string key, string value) =>
        ChangeMeta(key, old => old == value ? null : value);
}
