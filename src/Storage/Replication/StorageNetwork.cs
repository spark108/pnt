using System.Collections.Concurrent;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Pnt.Core;
using Pnt.Tap;
using Pnt.Transport;
using Pnt.Update;

namespace Pnt.Storage;

internal record StoragePeerCall(int Protocol, string Sender, string Target, string Kind, Guid Nonce, long Expires,
    Guid Area, Guid Version, string[] Hashes, StorageJournalCursor? Cursor = null, int Length = 0,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] SignedCoordinatorRolloutCommand? UpdateGrant = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool FreshUpdateCopy = false);
internal record StoragePeerEnvelope(StoragePeerCall Call, byte[] Certificate, byte[] Signature);
internal record StoragePeerInfo(int Protocol, StorageArea[] Areas, StoragePoolSpace? Space = null, Guid[]? WritableAreas = null,
    bool PriorityMetadata = false);
internal record StoragePeerStatus(string Node, StoragePeerInfo? Storage, string? Error);

internal sealed partial class StorageNetwork(Store members, X509Certificate2 identity)
{
    internal const int PlacementHops = 4;
    internal const string Request = "storage-peer";
    const int Protocol = 1;
    const int InventoryLimit = 32;
    readonly string self = Certificate.Id(identity);
    readonly RouteTransport routes = new(members, identity);
    readonly ConcurrentDictionary<Guid, long> seen = new();
    readonly SemaphoreSlim transfers = new(4);
    readonly SemaphoreSlim queries = new(4);

    internal Node[] StorageMembers() => members.Get("cluster") is not null && members.Self()?.Removed == false && members.Get("left") != "1"
        ? members.Nodes().Where(node => !node.Removed).ToArray() : [];

    internal TapStatus[] StorageTapDevices() => members.TapConfig() is { Enabled: true } config
        ? members.TapStatuses().Where(status => status.Epoch == config.Id).ToArray() : [];

    internal Node SnapshotMember(string author)
    {
        if (author is not { Length: 16 } || !author.All(Uri.IsHexDigit)) throw new ArgumentException("Недопустимый автор Storage.");
        if (author == self) return new Node(self, "", "", Certificate.Fingerprint(identity), 0);
        return members.Resolve(author) is { Removed: false } member ? member :
            throw new UnauthorizedAccessException("Автор снимка Storage отсутствует в кластере.");
    }

    static byte[] SignedBytes(StoragePeerCall call) => JsonSerializer.SerializeToUtf8Bytes(call, App.Json);

    internal StoragePeerEnvelope Sign(StoragePeerCall call)
    {
        using var key = identity.GetECDsaPrivateKey() ?? throw new AuthenticationException("Сертификат PNT не поддерживает подпись.");
        return new(call, identity.RawData, key.SignData(SignedBytes(call), HashAlgorithmName.SHA256));
    }

    StoragePeerCall Authenticate(Message message)
    {
        var envelope = message.StoreData?.Deserialize<StoragePeerEnvelope>(App.Json);
        var call = envelope?.Call;
        var now = App.Now;
        if (members.Get("cluster") is null || members.Get("left") == "1" || members.Self()?.Removed != false ||
            call is null || envelope!.Certificate is not { Length: > 0 and <= 4096 } ||
            envelope.Signature is not { Length: > 0 and <= 256 } || call.Protocol != Protocol ||
            call.Sender is null || call.Sender == self || call.Sender != message.Id || call.Target != self || message.Target != self ||
            call.Nonce == Guid.Empty || call.Expires <= now || call.Expires > now + 60_000 ||
            call.Hashes is null || call.Hashes.Length > InventoryLimit || members.Resolve(call.Sender) is not { } member)
            throw new AuthenticationException("Узел или запрос Storage не авторизован.");
        using var signer = X509CertificateLoader.LoadCertificate(envelope.Certificate);
        using var key = signer.GetECDsaPublicKey();
        if (Certificate.Id(signer) != member.Id || Certificate.Fingerprint(signer) != member.Cert ||
            key?.VerifyData(SignedBytes(call), envelope.Signature, HashAlgorithmName.SHA256) != true)
            throw new AuthenticationException("Подпись запроса Storage не совпадает с сертификатом узла.");
        foreach (var old in seen)
            if (old.Value <= now) seen.TryRemove(old);
        if (seen.Count >= 8192 || !seen.TryAdd(call.Nonce, call.Expires))
            throw new AuthenticationException("Повтор или превышение лимита запросов Storage.");
        return call;
    }

    internal async Task Serve(StorageControl core, Stream stream, Message message, CancellationToken cancellation)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        budget.CancelAfter(TimeSpan.FromSeconds(30));
        var token = budget.Token;
        SemaphoreSlim? slot = null;
        var started = false;
        try
        {
            var call = Authenticate(message);
            var limit = call.Kind is "block" or "placed-block" or "store-block" or "store-block-retained" or
                "store-block-high" or "store-block-low" or "store-block-update" ? transfers : queries;
            if (!await limit.WaitAsync(0, token)) throw new IOException("Узел Storage занят.");
            slot = limit;
            switch (call.Kind)
            {
                case "journal-streams" when call.Hashes.Length == 0 && call.Cursor is null:
                    var streams = core.UseFiles(files => files.Streams(call.Area, call.Sender), token);
                    await Send("storage-journal-streams", streams);
                    break;
                case "journal-page" when call.Hashes.Length == 0 && ValidCursor(call.Cursor):
                    var page = core.UseFiles(files => files.JournalPage(call.Area, call.Sender, call.Cursor!), token);
                    await Send("storage-journal-page", page);
                    break;
                case "priority-streams" when call.Hashes.Length == 0 && call.Cursor is null:
                    var priorities = core.UseFiles(files => files.PriorityStreams(call.Area, call.Sender), token);
                    await Send("storage-priority-streams", priorities);
                    break;
                case "priority-page" when call.Hashes.Length == 0 && ValidCursor(call.Cursor):
                    var priorityPage = core.UseFiles(files => files.PriorityPage(call.Area, call.Sender, call.Cursor!), token);
                    await Send("storage-priority-page", priorityPage);
                    break;
                case "store-block" or "store-block-retained" or "store-block-high" or "store-block-low"
                    when call.Hashes is [var offered] && call.Version != Guid.Empty &&
                    call.Length is > 0 and <= StorageChunker.Maximum && StorageBlockFile.Valid(new(call.Area, offered)):
                    core.UseFiles(files => { files.CanAcceptPlacement(call.Sender, call.Area); return true; }, token);
                    await Send("storage-block-ready", call.Length);
                    var incoming = new byte[call.Length];
                    await stream.ReadExactlyAsync(incoming, token);
                    if (StorageBlockFile.Identify(call.Area, incoming).Hash != offered)
                        throw new InvalidDataException("Полученный блок Storage повреждён.");
                    var priority = call.Kind switch
                    {
                        "store-block-high" => StoragePriority.High,
                        "store-block-low" => StoragePriority.Low,
                        _ => StoragePriority.Medium
                    };
                    var receipt = await core.UseFilesAsync(files => files.AcceptPlacement(call.Sender, call.Area, incoming, token, this,
                        retained: call.Kind == "store-block-retained", priority: priority), token);
                    await Send("storage-block-saved", SignPlacement(call, receipt));
                    break;
                case "store-block-update" when call.Hashes is [var moved] && call.Version != Guid.Empty &&
                    call.Area != StorageMetadata.SystemArea && call.Length is > 0 and <= StorageChunker.Maximum &&
                    StorageBlockFile.Valid(new(call.Area, moved)):
                    bool AuthorizedTransfer() => CanUseUpdateGrant(call.UpdateGrant, call.Sender) &&
                        DifferentFailureDomain(call.Sender, self);
                    if (!core.AuditReadOnly || !AuthorizedTransfer())
                        throw new UnauthorizedAccessException("Перенос блока не подтверждён действующим координатором обновления.");
                    await Send("storage-block-ready", call.Length);
                    var transferred = new byte[call.Length];
                    await stream.ReadExactlyAsync(transferred, token);
                    if (StorageBlockFile.Identify(call.Area, transferred).Hash != moved)
                        throw new InvalidDataException("Полученный для обновления блок Storage повреждён.");
                    var durable = core.UseFiles(files => files.AcceptUpdatePlacement(call.Sender, call.Area, call.Version,
                        transferred, AuthorizedTransfer, token, fresh: call.FreshUpdateCopy), token);
                    await Send("storage-block-saved", SignPlacement(call, durable));
                    break;
                case "hello" when call.Hashes.Length == 0:
                    var areas = core.UseFiles(files => files.AreasFor(call.Sender).Take(256).ToArray(), token);
                    if (areas.Length == 0) throw new UnauthorizedAccessException("Узел не допущен к областям Storage.");
                    var writable = core.AuditReadOnly ? [] : core.UseFiles(files => files.SyncTargets().Where(peer => peer.Node == call.Sender)
                        .Select(peer => peer.Area).ToArray(), token);
                    var space = writable.Length == 0 ? null : core.LocalPoolSpace(token);
                    await Send("storage-hello", new StoragePeerInfo(Protocol, areas, space, writable, PriorityMetadata: true));
                    break;
                case "locate" or "locate-stable" or "locate-update-stable" when call.Hashes.Length > 0:
                    var hashes = core.UseFiles(files =>
                    {
                        if (call.Kind == "locate-update-stable" && !core.AuditReadOnly)
                            throw new IOException("Узел не подтвердил аудит PNT Storage.");
                        if (!files.AreasFor(call.Sender).Any(area => area.Id == call.Area))
                            throw new UnauthorizedAccessException("Для узла нет права чтения области.");
                        if (call.Kind == "locate-update-stable") return call.Hashes.Distinct()
                            .Where(hash => files.HasStableBlock(call.Sender, call.Area, call.Version, hash, token)).ToArray();
                        return call.Hashes.Distinct().Where(hash =>
                        {
                            token.ThrowIfCancellationRequested();
                            try
                            {
                                if (call.Kind == "locate-stable") return files.HasStableBlock(call.Sender, call.Area, call.Version, hash, token);
                                files.OpenBlock(call.Sender, call.Area, call.Version, hash, token);
                                return true;
                            }
                            catch (IOException) { return false; }
                        }).ToArray();
                    }, token);
                    await Send("storage-locations", hashes);
                    break;
                case "block" or "placed-block" when call.Hashes is [var hash] && call.Length is >= 0 and <= PlacementHops:
                    var bytes = await core.UseFilesAsync(files => call.Kind == "block"
                        ? files.OpenBlockDistributed(call.Sender, call.Area, call.Version, hash, this, token)
                        : files.OpenPlacedBlockDistributed(call.Sender, call.Area, hash, this, call.Length, token), token);
                    started = true;
                    await Send("storage-block", bytes.Length);
                    await stream.WriteAsync(bytes, token);
                    await stream.FlushAsync(token);
                    break;
                default: throw new ArgumentException("Неизвестная операция Storage.");
            }
        }
        catch (Exception e) when (!started && e is (IOException or InvalidDataException or ArgumentException or JsonException or
            UnauthorizedAccessException or CryptographicException or AuthenticationException))
        {
            await Peer.Send(stream, new Message("error", RequestId: message.RequestId, Error: e.Message), token);
        }
        finally { slot?.Release(); }

        Task Send<T>(string type, T body) => Peer.Send(stream,
            new Message(type, self, RequestId: message.RequestId, StoreData: JsonSerializer.SerializeToElement(body, App.Json)), token);
    }

    internal async Task<StoragePeerInfo> Probe(string target, CancellationToken token)
    {
        using var budget = Budget(token);
        using var peer = await routes.Connect(target, cancellation: budget.Token);
        var reply = await Call(peer, NewCall(target, "hello", Guid.Empty, Guid.Empty, []), "storage-hello", budget.Token);
        var info = reply.Deserialize<StoragePeerInfo>(App.Json) ?? throw new IOException("Узел не вернул возможности Storage.");
        if (info.Space is { } space && (space.Capacity < 0 || space.Reserve < 0 || space.Free < 0 || space.Free > space.Capacity ||
            space.ReservePercent is < 0 or > 100)) throw new IOException("Некорректная ёмкость узла Storage.");
        ObservePriorityCapability(target, info);
        return info;
    }

    internal async Task<string[]> Locate(string target, Guid area, Guid version, string[] hashes, CancellationToken token,
        bool stable = false, bool duringUpdate = false)
    {
        if (hashes is not { Length: > 0 and <= InventoryLimit } ||
            hashes.Any(hash => !StorageBlockFile.Valid(new StorageBlockId(area, hash))))
            throw new ArgumentException("Укажите до 32 идентификаторов блоков Storage.");
        using var budget = Budget(token);
        using var peer = await routes.Connect(target, cancellation: budget.Token);
        var kind = duringUpdate ? "locate-update-stable" : stable ? "locate-stable" : "locate";
        var reply = await Call(peer, NewCall(target, kind, area, version, hashes), "storage-locations", budget.Token);
        var found = reply.Deserialize<string[]>(App.Json);
        return found is { Length: <= InventoryLimit } && found.All(hashes.Contains) ? found :
            throw new IOException("Недопустимый ответ о расположении блоков.");
    }

    internal async Task<byte[]> Download(string target, Guid area, Guid version, string hash, CancellationToken token, bool placed = false,
        int hops = PlacementHops)
    {
        if (!StorageBlockFile.Valid(new StorageBlockId(area, hash))) throw new ArgumentException("Недопустимый хеш Storage.");
        using var budget = Budget(token);
        using var peer = await routes.Connect(target, cancellation: budget.Token);
        var request = NewCall(target, placed ? "placed-block" : "block", area, version, [hash]) with { Length = placed ? hops : 0 };
        var reply = await Call(peer, request, "storage-block", budget.Token);
        if (!reply.TryGetInt32(out var size) || size is < 1 or > StorageChunker.Maximum)
            throw new IOException("Недопустимый размер получаемого блока.");
        var bytes = new byte[size];
        await peer.Stream.ReadExactlyAsync(bytes, budget.Token);
        if (Convert.ToHexStringLower(SHA256.HashData(bytes)) != hash) throw new IOException("Полученный блок повреждён.");
        return bytes;
    }

    internal async Task<StoragePeerStatus[]> Discover(string[] peers, CancellationToken token)
    {
        using var limit = new SemaphoreSlim(4);
        return await Task.WhenAll(peers.Select(Query));

        async Task<StoragePeerStatus> Query(string peer)
        {
            await limit.WaitAsync(token);
            try { return new(peer, await Probe(peer, token), null); }
            catch (Exception e) when (Unavailable(e, token))
            { return new(peer, null, e.Message); }
            finally { limit.Release(); }
        }
    }

    internal async Task<byte[]> FindBlock(string[] peers, Guid area, Guid version, StorageExtent extent, CancellationToken token,
        string[]? placed = null) => (await FindBlockSource(peers, area, version, extent, token, placed)).Bytes;

    internal async Task<(byte[] Bytes, string Source)> FindBlockSource(string[] peers, Guid area, Guid version, StorageExtent extent,
        CancellationToken token, string[]? placed = null)
    {
        Exception? lastError = null;
        foreach (var peer in peers)
        {
            token.ThrowIfCancellationRequested();
            try
            {
                var bytes = await Download(peer, area, version, extent.Hash, token, placed?.Contains(peer) == true);
                if (bytes.Length != extent.Length) throw new IOException("Длина полученного блока не совпадает с манифестом.");
                return (bytes, peer);
            }
            catch (Exception e) when (Unavailable(e, token)) { lastError = e; }
        }
        throw new IOException($"Нет доступной копии блока {extent.Hash} на смещении {extent.Offset}.", lastError);
    }

    static bool Unavailable(Exception e, CancellationToken token) => !token.IsCancellationRequested &&
        e is (IOException or SocketException or AuthenticationException or OperationCanceledException or TimeoutException or JsonException);

    static CancellationTokenSource Budget(CancellationToken token)
    {
        var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(18));
        return budget;
    }

    internal StoragePeerCall NewCall(string target, string type, Guid area, Guid version, string[] hashes) =>
        new(Protocol, self, target, type, Guid.NewGuid(), App.Now + 30_000, area, version, hashes);

    async Task<JsonElement> Call(Peer peer, StoragePeerCall call, string expected, CancellationToken token)
    {
        var task = await SendCall(peer, call, token);
        return await ReadReply(peer, task, call.Target, expected, token);
    }

    Task<Message> SendCall(Peer peer, StoragePeerCall call, CancellationToken token) =>
        RouteTransport.SendTask(peer, new Message(Request, self, Target: call.Target,
            StoreData: JsonSerializer.SerializeToElement(Sign(call), App.Json))).WaitAsync(token);

    static async Task<JsonElement> ReadReply(Peer peer, Message task, string target, string expected, CancellationToken token)
    {
        var reply = await RouteTransport.ReadResult(peer, task.RequestId, TimeSpan.FromSeconds(12), token);
        if (reply.Type != expected || reply.Id != target || reply.StoreData is not { } data)
            throw new IOException(reply.Error ?? "Узел не поддерживает запрошенную операцию Storage.");
        return data;
    }
}
