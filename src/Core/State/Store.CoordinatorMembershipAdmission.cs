using System.Text.Json;
using Microsoft.Data.Sqlite;
using Pnt.Cluster;

namespace Pnt.Core;

sealed partial class Store
{
    internal T ChangeCoordinatorMembership<T>(Func<CoordinatorMembershipWrite, T> operation) => Write(connection =>
    {
        using var tx = new CoordinatorMembershipWrite(connection);
        var result = operation(tx);
        tx.Commit();
        return result;
    });

    internal sealed partial class CoordinatorMembershipWrite(SqliteConnection connection) : IDisposable
    {
        readonly SyncBatch batch = new(connection);

        internal string? State => batch.Scalar("SELECT v FROM meta WHERE k='coordinator:state'") as string;
        internal string? Cluster => batch.Scalar("SELECT v FROM meta WHERE k='cluster'") as string;
        internal string? Self => batch.Scalar("SELECT v FROM meta WHERE k='self'") as string;
        internal string? KeyHash => batch.Scalar("SELECT v FROM meta WHERE k='key_hash'") as string;
        internal bool Left => batch.Scalar("SELECT v FROM meta WHERE k='left'") as string == "1";
        internal List<Node> Nodes() => batch.Read<Node>("nodes");
        internal JoinRequest? FindJoin(string node) => batch.Read<JoinRequest>("join_requests").FirstOrDefault(value => value.Id == node);

        internal void PutNode(Node value) => batch.Execute("""
            INSERT INTO nodes(id,json,version) VALUES($id,$json,$version)
            ON CONFLICT(id) DO UPDATE SET json=excluded.json,version=excluded.version
            """, ("$id", value.Id), ("$json", JsonSerializer.Serialize(value, App.Json)), ("$version", value.Version));

        internal void AcceptJoin(JoinRequest request) => batch.Execute("UPDATE join_requests SET json=$json WHERE id=$id",
            ("$json", JsonSerializer.Serialize(request with { Status = "accepted" }, App.Json)), ("$id", request.Id));

        internal void SetState(string serialized) => Metadata(CoordinatorState.Key, serialized);
        internal void RecordOwnDeparture() => Metadata("left", "1");

        internal void StartAdmission(string cluster, string self, string keyHash, string fingerprint, SignedCoordinatorRevocation[] revoked)
        {
            Metadata("cluster", cluster);
            Metadata("self", self);
            Metadata("key_hash", keyHash);
            Metadata("bootstrap_peer_cert", fingerprint);
            if (revoked.Length != 0) Metadata("coordinator:revocations", JsonSerializer.Serialize(revoked, App.Json));
        }

        void Metadata(string key, string value) => batch.Execute("""
            INSERT INTO meta(k,v) VALUES($key,$value) ON CONFLICT(k) DO UPDATE SET v=excluded.v
            """, ("$key", key), ("$value", value));

        internal void Commit() => batch.Commit();

        public void Dispose() => batch.Dispose();
    }
}
