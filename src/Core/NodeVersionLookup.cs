using System.Collections.Concurrent;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Pnt.Cluster;
using Pnt.Transport;
using Pnt.Update;

namespace Pnt.Core;

internal sealed record NodeSoftware(string Node, string Version, string? Revision);
internal sealed record NodeVersionQuery(Guid Nonce, string Cluster, Guid Authority, string Requester, string Recipient,
    bool OwnSoftware, string[] Nodes, long Expires);
internal sealed record SignedNodeVersionQuery(NodeVersionQuery Query, byte[] Certificate, byte[] Signature);
internal sealed record SignedNodeVersionReply(NodeSoftware[] Versions, byte[] Certificate, byte[] Signature);

internal sealed class NodeVersionLookup(Store db, X509Certificate2 identity)
{
    internal const string LocalRequest = "local-node-versions";
    internal const string SyncName = "node-versions-v1";
    const string Result = "node-versions";
    const int PageSize = 128;
    static readonly TimeSpan LocalTimeout = TimeSpan.FromSeconds(20);
    static readonly TimeSpan CoordinatorTimeout = TimeSpan.FromSeconds(16);
    static readonly TimeSpan TargetTimeout = TimeSpan.FromSeconds(10);
    readonly string self = Certificate.Id(identity);
    readonly SemaphoreSlim probes = new(8);
    readonly ConcurrentDictionary<string, CachedVersion> cache = new(StringComparer.Ordinal);

    sealed record CachedVersion(Guid Authority, string Fingerprint, NodeSoftware? Value, long Until);

    internal static bool Known(string? version) => version is { Length: > 0 and <= 128 } &&
        !string.IsNullOrWhiteSpace(version) && !version.Any(char.IsControl);

    internal static async Task<IReadOnlyDictionary<string, string>> Load(X509Certificate2 identity, CancellationToken token = default)
    {
        try
        {
            var reply = await CoordinatorMigration.Request(identity, new Message(LocalRequest), LocalTimeout, token);
            return (reply.StoreData?.Deserialize<NodeSoftware[]>(App.Json) ?? []).ToDictionary(version => version.Node,
                version => version.Version, StringComparer.Ordinal);
        }
        catch (Exception error) when (Unavailable(error, token)) { return new Dictionary<string, string>(); }
    }

    internal async Task<Message> ResolveLocal(Message request, CoordinatorConfiguration? authority, RouteTransport routing, CancellationToken token)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(CoordinatorTimeout);
        try
        {
            if (authority is null || Member(authority, self) is null || Member(authority, authority.Coordinator) is not { } coordinator)
                return Reply(request, []);
            var missing = db.Nodes().Where(node => !node.Removed && !Known(node.SoftwareVersion)).Select(node => node.Id).ToArray();
            if (missing.Length == 0) return Reply(request, []);
            NodeSoftware[] versions;
            if (coordinator.Node == self) versions = await Resolve(authority, missing, routing, budget.Token);
            else
            {
                using var pages = new SemaphoreSlim(2);
                var found = await Task.WhenAll(missing.Chunk(PageSize).Select(async page =>
                {
                    var entered = false;
                    try
                    {
                        await pages.WaitAsync(budget.Token);
                        entered = true;
                        return await Fetch(authority, coordinator, page, false, routing, budget.Token);
                    }
                    catch (Exception error) when (Unavailable(error, token)) { return []; }
                    finally { if (entered) pages.Release(); }
                }));
                versions = found.SelectMany(page => page).ToArray();
            }
            return Reply(request, StillCurrent(authority) ? versions : []);
        }
        catch (Exception error) when (Unavailable(error, token)) { return Reply(request, []); }
    }

    internal async Task<Message> Receive(Message request, CoordinatorConfiguration? authority, RouteTransport routing, CancellationToken token)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(CoordinatorTimeout - TimeSpan.FromSeconds(2));
        try
        {
            if (authority is null || request.StoreData?.Deserialize<SignedNodeVersionQuery>(App.Json) is not { Query: { } query } signed ||
                query.Nonce == Guid.Empty || query.Expires <= App.Now || query.Expires > App.Now + 60_000 ||
                query.Cluster != authority.Cluster || query.Authority != authority.Revision || request.Target != self ||
                query.Recipient != self || request.Id != query.Requester || query.Nodes is not { Length: > 0 and <= PageSize } ||
                query.Nodes.Any(id => id is not { Length: 16 } || !id.All(char.IsAsciiHexDigitLower)) ||
                query.Nodes.Distinct(StringComparer.Ordinal).Count() != query.Nodes.Length ||
                Member(authority, query.Requester) is not { } requester || Member(authority, self) is null ||
                (query.OwnSoftware ? query.Requester != authority.Coordinator || query.Nodes is not [var node] || node != self : self != authority.Coordinator) ||
                !CoordinatorMigration.Verify(QueryBytes(query), requester.Node, requester.Fingerprint, signed.Certificate, signed.Signature))
                return Error(request, "Запрос версии не подтверждён действующим составом PNT.");

            var versions = query.OwnSoftware
                ? OwnVersion() is { } own ? [own] : Array.Empty<NodeSoftware>()
                : await Resolve(authority, query.Nodes, routing, budget.Token);
            if (!StillCurrent(authority)) return Error(request, "Ревизия координатора PNT изменилась.");
            var result = new SignedNodeVersionReply(versions, identity.RawData, CoordinatorMigration.Sign(ReplyBytes(query, versions), identity));
            return new Message(Result, self, RequestId: request.RequestId, StoreData: JsonSerializer.SerializeToElement(result, App.Json));
        }
        catch (Exception error) when (Unavailable(error, token))
        { return Error(request, "Узел не подтвердил версию PNT."); }
    }

    async Task<NodeSoftware[]> Resolve(CoordinatorConfiguration authority, string[] requested, RouteTransport routing, CancellationToken token)
    {
        var results = await Task.WhenAll(requested.Select(node => ResolveOne(authority, node, routing, token)));
        return results.OfType<NodeSoftware>().ToArray();
    }

    async Task<NodeSoftware?> ResolveOne(CoordinatorConfiguration authority, string node, RouteTransport routing, CancellationToken token)
    {
        if (Member(authority, node) is not { } target) return null;
        if (node == self) return OwnVersion();
        if (db.Resolve(node) is { } known && FromNode(known) is { } local) return local;
        if (Cached() is { } cached) return cached.Value;
        var entered = false;
        try
        {
            await probes.WaitAsync(token);
            entered = true;
            if (Cached() is { } ready) return ready.Value;
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
            budget.CancelAfter(TargetTimeout);
            var found = (await Fetch(authority, target, [node], true, routing, budget.Token)).SingleOrDefault();
            cache[node] = new(authority.Revision, target.Fingerprint, found, App.Now + (found is null ? 10_000 : 60_000));
            return found;
        }
        catch (Exception error) when (Unavailable(error, CancellationToken.None)) { return null; }
        finally { if (entered) probes.Release(); }

        CachedVersion? Cached() => cache.TryGetValue(node, out var entry) && entry.Authority == authority.Revision &&
            entry.Fingerprint == target.Fingerprint && entry.Until > App.Now ? entry : null;
    }

    async Task<NodeSoftware[]> Fetch(CoordinatorConfiguration authority, CoordinatorMember recipient, string[] nodes,
        bool ownSoftware, RouteTransport routing, CancellationToken token)
    {
        var query = new NodeVersionQuery(Guid.NewGuid(), authority.Cluster, authority.Revision, self, recipient.Node, ownSoftware,
            nodes, App.Now + 30_000);
        var signed = new SignedNodeVersionQuery(query, identity.RawData, CoordinatorMigration.Sign(QueryBytes(query), identity));
        using var peer = await routing.Connect(recipient.Node, cancellation: token);
        // Older peers ignore Name and return an ordinary sync snapshot. Trust this response only when the peer is the endpoint.
        var sent = await RouteTransport.SendTask(peer, new Message("sync", self, Name: SyncName, Target: recipient.Node,
            StoreData: JsonSerializer.SerializeToElement(signed, App.Json))).WaitAsync(token);
        var reply = await RouteTransport.ReadResult(peer, sent.RequestId, CoordinatorTimeout, token);
        if (reply.Id != recipient.Node || reply.Error is not null) return [];
        if (reply.Type == Result && reply.StoreData?.Deserialize<SignedNodeVersionReply>(App.Json) is { Versions: { } versions } proof &&
            versions.Length <= nodes.Length && versions.All(version => version is not null && nodes.Contains(version.Node) && Known(version.Version)) &&
            versions.Select(version => version.Node).Distinct(StringComparer.Ordinal).Count() == versions.Length &&
            CoordinatorMigration.Verify(ReplyBytes(query, versions), recipient.Node, recipient.Fingerprint, proof.Certificate, proof.Signature))
            return versions;
        if (reply.Type != "sync" || peer.RemoteId != recipient.Node || peer.RemoteFingerprint != recipient.Fingerprint) return [];
        return (reply.Nodes ?? []).Where(node => node is { Removed: false, Id: not null } && nodes.Contains(node.Id) &&
                Member(authority, node.Id)?.Fingerprint == node.Cert)
            .Select(FromNode).OfType<NodeSoftware>().DistinctBy(version => version.Node).ToArray();
    }

    CoordinatorMember? Member(CoordinatorConfiguration authority, string node) => authority.Members.FirstOrDefault(member => member.Node == node) is { } signed &&
        db.Resolve(node) is { } local && local.Id == node && local.Cert == signed.Fingerprint ? signed : null;

    bool StillCurrent(CoordinatorConfiguration authority) => CoordinatorState.LoadConfiguration(db)?.Revision == authority.Revision;
    NodeSoftware? OwnVersion() => Known(ComponentRelease.InstalledVersion) ? new(self, ComponentRelease.InstalledVersion!, ComponentRelease.Installed) : null;
    static NodeSoftware? FromNode(Node node) => Known(node.SoftwareVersion) ? new(node.Id, node.SoftwareVersion!, node.SoftwareRevision) : null;
    static bool Unavailable(Exception error, CancellationToken token) => !token.IsCancellationRequested &&
        error is IOException or SocketException or OperationCanceledException or AuthenticationException or JsonException or InvalidOperationException;
    static byte[] QueryBytes(NodeVersionQuery query) => JsonSerializer.SerializeToUtf8Bytes(new { Purpose = SyncName, Query = query }, App.Json);
    static byte[] ReplyBytes(NodeVersionQuery query, NodeSoftware[] versions) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = Result, Query = query, Versions = versions }, App.Json);
    static Message Reply(Message request, NodeSoftware[] versions) =>
        new(request.Type, StoreData: JsonSerializer.SerializeToElement(versions, App.Json));
    Message Error(Message request, string error) => new(Result, self, Error: error, RequestId: request.RequestId);
}
