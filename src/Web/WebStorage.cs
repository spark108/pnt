using System.Net.Sockets;
using System.Security.Authentication;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Pnt.Cluster;
using Pnt.Core;
using Pnt.Storage;

namespace Pnt.Web;

internal sealed class WebStorage(Store db, StorageControl? storage,
    Func<CoordinatorNodeOperation, CancellationToken, Task<JsonElement?>>? submit)
{
    internal const string ReadOperation = "storage-read";
    internal const string Operation = "storage-settings";

    sealed record AreaSettings(string? Name, string? Policy, int? Minimum, int? Target);
    sealed record VolumeSettings(string? Path, long? Limit, long? Reserve, long? SystemReserve, int? Priority, string? Mode);
    sealed record BalanceSettings(string? Mode);
    sealed record ReserveSettings(int? Percent);
    sealed record ScrubSettings(Guid? Volume);
    sealed record TrashRestoreSettings(string? Path);

    internal static string ClusterTarget(Store db, string self) =>
        CoordinatorPartitionSettings.LocalView(db)?.Observation.Candidate ??
        CoordinatorState.LoadConfiguration(db)?.Coordinator ?? self;

    internal static bool IsClusterMutation(JsonElement? payload) =>
        payload?.Deserialize<WebStorageMutation>(App.Json)?.Kind is "area-create" or "area-policy" or "area-remove" or
            "member-admit" or "member-revoke" or "trash-restore" or "trash-purge" or "trash-empty";

    internal static bool IsClusterRead(WebStorageRead read) => read.Kind is "area" or "areas" or "trash";

    internal void Map(WebApplication server)
    {
        var api = server.MapGroup("/api/storage");
        api.MapGet("/areas", (CancellationToken token) => Read(null, new("areas"), token));
        api.MapGet("/areas/{area:guid}", (Guid area, CancellationToken token) => Read(null, new("area", Area: area), token));
        api.MapPost("/areas", (AreaSettings input, CancellationToken token) =>
            Change(null, new("area-create", Name: input.Name, Policy: input.Policy, Minimum: input.Minimum,
                Target: input.Target), token));
        api.MapPatch("/areas/{area:guid}/policy", (Guid area, AreaSettings input, CancellationToken token) =>
            Change(null, new("area-policy", Area: area, Policy: input.Policy, Minimum: input.Minimum, Target: input.Target), token));
        api.MapDelete("/areas/{area:guid}", (Guid area, CancellationToken token) => Change(null, new("area-remove", Area: area), token));
        api.MapPut("/areas/{area:guid}/members/{id}", (Guid area, string id, CancellationToken token) => SetMember(area, id, true, token));
        api.MapDelete("/areas/{area:guid}/members/{id}", (Guid area, string id, CancellationToken token) => SetMember(area, id, false, token));
        var trash = api.MapGroup("/areas/{area:guid}/trash");
        trash.MapGet("", (Guid area, string? after, int? limit, CancellationToken token) =>
            Read(null, new("trash", Area: area, After: after, Limit: limit ?? 24), token));
        trash.MapPost("/{id:guid}/restore", (Guid area, Guid id, TrashRestoreSettings input, CancellationToken token) =>
            Change(null, new("trash-restore", Area: area, Path: input.Path, TrashItem: id), token));
        trash.MapDelete("/{id:guid}", (Guid area, Guid id, CancellationToken token) =>
            Change(null, new("trash-purge", Area: area, TrashItem: id), token));
        trash.MapDelete("", (Guid area, CancellationToken token) =>
            Change(null, new("trash-empty", Area: area), token));

        var node = api.MapGroup("/nodes/{id}");
        node.MapGet("/volumes", (string id, CancellationToken token) => Read(id, new("volumes"), token));
        node.MapPost("/volumes", (string id, VolumeSettings input, CancellationToken token) =>
            Change(id, new("volume-add", Path: input.Path, Limit: input.Limit, Reserve: input.Reserve,
                SystemReserve: input.SystemReserve, Priority: input.Priority), token));
        node.MapPatch("/volumes/{volume:guid}", (string id, Guid volume, VolumeSettings input, CancellationToken token) =>
            Change(id, new("volume-change", Volume: volume, Limit: input.Limit, Reserve: input.Reserve,
                SystemReserve: input.SystemReserve, Priority: input.Priority, Mode: input.Mode), token));
        node.MapDelete("/volumes/{volume:guid}", (string id, Guid volume, CancellationToken token) =>
            Change(id, new("volume-remove", Volume: volume), token));
        node.MapPatch("/balance", (string id, BalanceSettings input, CancellationToken token) =>
            Change(id, new("balance", Mode: input.Mode), token));
        node.MapPatch("/reserve", (string id, ReserveSettings input, CancellationToken token) =>
            Change(id, new("reserve", Percent: input.Percent), token));
        node.MapGet("/blocks", (string id, Guid? area, Guid? volume, string? after, int? limit, CancellationToken token) =>
            Read(id, new("blocks", area, volume, after, limit ?? 50), token));
        node.MapGet("/blocks/{area:guid}/{hash}", (string id, Guid area, string hash, Guid? volume, CancellationToken token) =>
            Read(id, new("block", area, volume, Hash: hash), token));
        node.MapPost("/scrub", (string id, ScrubSettings input, CancellationToken token) =>
            Change(id, new("scrub", Volume: input.Volume), token));
    }

    string Self() => db.Self() is { Removed: false } member ? member.Id : throw new IOException("Локальный узел PNT недоступен.");

    string Target(string? id, string self)
    {
        if (id is null) return ClusterTarget(db, self);
        id = NodeId(id);
        return db.Resolve(id) is { Removed: false } member && member.Id == id
            ? id : throw new FileNotFoundException("Узел PNT не найден.");
    }

    static string NodeId(string id) => id.Length == 16 && id.All(Uri.IsHexDigit)
        ? id.ToLowerInvariant() : throw new ArgumentException("Укажите ID узла PNT.");

    Task<IResult> Read(string? id, WebStorageRead read, CancellationToken token) => Reply(async () =>
    {
        var self = Self();
        var target = Target(id, self);
        if (target == self)
            return (storage ?? throw new IOException("Локальное хранилище PNT недоступно.")).ReadWebStorage(read, token);
        return await Submit(target, ReadOperation, read, token) ??
            throw new IOException("Узел не вернул данные PNT Storage.");
    }, token);

    Task<IResult> Change(string? id, WebStorageMutation request, CancellationToken token) => Reply(() =>
    {
        var self = Self();
        return Submit(Target(id, self), Operation, request, token);
    }, token);

    Task<IResult> SetMember(Guid area, string id, bool admit, CancellationToken token) => Reply(() =>
    {
        var self = Self();
        var member = admit ? Target(id, self) : NodeId(id);
        return Submit(ClusterTarget(db, self), Operation,
            new WebStorageMutation(admit ? "member-admit" : "member-revoke", Area: area, Member: member), token);
    }, token);

    Task<JsonElement?> Submit<T>(string target, string kind, T input, CancellationToken token) =>
        (submit ?? throw new IOException("Управление PNT Storage через координатора недоступно."))(
            new CoordinatorNodeOperation(target, kind, JsonSerializer.SerializeToElement(input, App.Json)), token);

    static async Task<IResult> Reply(Func<Task<JsonElement?>> request, CancellationToken token)
    {
        try
        {
            var reply = await request();
            return reply is { } value ? Results.Json(value) : Results.Ok(new { });
        }
        catch (Exception error) when (error is ArgumentException or JsonException)
        { return Results.BadRequest(new { error = error.Message }); }
        catch (Exception error) when (error is FileNotFoundException or DirectoryNotFoundException)
        { return Results.NotFound(new { error = error.Message }); }
        catch (UnauthorizedAccessException error)
        { return Results.Json(new { error = error.Message }, statusCode: 403); }
        catch (StorageAuditReadOnlyException error)
        { return Results.Conflict(new { error = error.Message }); }
        catch (StoragePathOccupiedException error)
        { return Results.Conflict(new { error = error.Message }); }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        { return Results.Json(new { error = "Истекло время ожидания ответа PNT Storage." }, statusCode: 503); }
        catch (Exception error) when (error is IOException or SocketException or AuthenticationException or TimeoutException or InvalidOperationException)
        { return Results.Json(new { error = error.GetBaseException().Message }, statusCode: 503); }
    }
}
