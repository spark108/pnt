using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Pnt;

internal sealed record ColdInventoryEntry(string Node, string Ssh, string Target);
internal sealed record ColdMigrationMember(ColdInventoryEntry Entry, Guid Stage, ColdPrepared? Prepared = null,
    string Phase = "pending", CoordinatorHandoff? Assignment = null, string? PackageDigest = null, bool CleanupPending = false);
internal sealed record ColdMigrationPlan(Guid Id, Guid Revision, string Release, long Version,
    string Phase, ColdMigrationMember[] Members, string? Detail = null);

internal sealed class CoordinatorColdMigration(Store db, X509Certificate2 identity)
{
    internal const string Request = "local-coordinator-cold-migrate";
    const string Key = "coordinator:cold-migration";
    readonly string self = Certificate.Id(identity);

    internal static ColdMigrationPlan? Load(Store store) => Read(store.Get(Key));

    internal ColdMigrationPlan Schedule(CoordinatorMigration migration, ColdInventoryEntry[] inventory)
    {
        if (migration.Current?.Configuration is not { Mode: CoordinatorState.Audit } configuration ||
            configuration.Coordinator != self || !migration.SystemWrites)
            throw new UnauthorizedAccessException("Холодный переход запускает действующий координатор в режиме audit.");
        var byId = new Dictionary<string, ColdInventoryEntry>(StringComparer.Ordinal);
        foreach (var entry in inventory)
        {
            if (entry is null || entry.Node is not { Length: 16 } id || !id.All(char.IsAsciiHexDigitLower) ||
                !CoordinatorColdSsh.ValidDestination(entry.Ssh) ||
                !CoordinatorRelease.IsTarget(entry.Target) || !byId.TryAdd(id, entry))
                throw new ArgumentException("Укажите уникальные ID, SSH-адреса и точные платформы существующих узлов.");
        }
        var expected = configuration.Members.Where(member => member.Node != self).OrderByDescending(member => member.Priority).ToArray();
        if (expected.Length != byId.Count || expected.Any(member => !byId.ContainsKey(member.Node)))
            throw new ArgumentException("В списке должны быть все участники подписанной таблицы, кроме координатора.");
        var entries = expected.Select(member =>
        {
            var entry = byId[member.Node];
            if (db.Resolve(member.Node) is not { Removed: false } node || node.Cert != member.Fingerprint ||
                !entry.Target.StartsWith(node.Platform == "windows" ? "win-" : "linux-", StringComparison.Ordinal))
                throw new IOException($"Идентичность или платформа узла {member.Node} не совпадает с таблицей.");
            return entry;
        }).ToArray();
        if (entries.Select(entry => entry.Ssh).Distinct(StringComparer.OrdinalIgnoreCase).Count() != entries.Length)
            throw new ArgumentException("У каждого участника должен быть собственный SSH-адрес.");

        ColdMigrationPlan? saved = null;
        db.ChangeColdPlan(Key, old =>
        {
            if (Read(old) is { } previous)
            {
                if (previous.Revision != configuration.Revision || !previous.Members.Select(member => member.Entry).SequenceEqual(entries))
                    throw new IOException("Для этого кластера уже принят другой план холодного перехода.");
                saved = previous;
                return null;
            }
            saved = new(Guid.NewGuid(), configuration.Revision, configuration.Release, 1, "staging",
                entries.Select(entry => new ColdMigrationMember(entry, Guid.NewGuid())).ToArray());
            return JsonSerializer.Serialize(saved, App.Json);
        });
        return saved!;
    }

    internal async Task Run(CoordinatorMigration migration, StorageControl storage, ComponentCache components,
        RouteTransport routing, CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested)
            {
                var plan = Load(db);
                var current = migration.Current;
                var state = current?.Configuration;
                if (plan is not null)
                {
                    try
                    {
                        if (plan.Phase == "complete") await Cleanup(plan, token);
                        else if (state is { Mode: CoordinatorState.Ready } && state.Release == plan.Release &&
                            (current!.Authority?.Root.Configuration.Previous ?? state.Previous) == plan.Revision)
                            Save(plan, plan with { Phase = "complete", Detail = null });
                        else if (state is { Mode: CoordinatorState.Audit } && state.Coordinator == self &&
                            migration.SystemWrites && state.Revision == plan.Revision)
                            await Step(plan, state, migration, storage, components, routing, token);
                    }
                    catch (Exception error) when (!token.IsCancellationRequested)
                    {
                        var saved = Load(db);
                        var message = error.GetBaseException().Message;
                        if (message.Length > 600) message = message[..600];
                        if (saved?.Id == plan.Id && saved.Detail != message)
                        {
                            Save(saved, saved with { Detail = message });
                            Console.Error.WriteLine("pnt: холодный переход: " + message);
                        }
                    }
                }
                await Task.Delay(TimeSpan.FromSeconds(10), token);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }

    async Task Step(ColdMigrationPlan plan, CoordinatorConfiguration configuration, CoordinatorMigration migration,
        StorageControl storage, ComponentCache components, RouteTransport routing, CancellationToken token)
    {
        if (plan.Phase == "staging")
        {
            var next = plan.Members.FirstOrDefault(member => member.Phase == "pending");
            if (next is null)
            {
                Save(plan, plan with { Phase = "freezing", Detail = null });
                return;
            }
            var authorized = configuration.Members.Single(member => member.Node == next.Entry.Node);
            if (await CoordinatorMigration.ConfirmParticipant(configuration, authorized, routing, token))
            {
                SetMember(plan, next with { Phase = "verified" });
                return;
            }
            if (next.Assignment is null || next.PackageDigest is null)
            {
                var artifact = await CoordinatorRelease.Prepare(components, plan.Release, next.Entry.Target, token);
                var handoff = CoordinatorMigration.CreateHandoff(db, identity, next.Entry.Node);
                SetMember(plan, next with { Assignment = handoff, PackageDigest = artifact.Digest });
                return;
            }
            var package = await components.GetPinned(next.PackageDigest, ComponentCache.MaxSize,
                _ => throw new IOException("Закреплённый комплект холодного перехода больше недоступен."), token);
            var directory = Directory.CreateTempSubdirectory("pnt-cold-assignment-");
            var file = Path.Combine(directory.FullName, "assignment.json");
            try
            {
                CoordinatorMigration.WriteHandoff(next.Assignment, file);
                var platform = next.Entry.Target.StartsWith("win-", StringComparison.Ordinal) ? "windows" : "linux";
                var peer = new ColdPeer(next.Entry.Node, platform, next.Entry.Ssh, authorized.Fingerprint);
                var bundle = new ColdBundle(package, file, plan.Release, next.Entry.Target, next.PackageDigest);
                var staged = await CoordinatorColdSsh.Prepare(peer, bundle, token, next.Stage);
                SetMember(plan, next with { Prepared = staged, Phase = "staged" });
            }
            finally
            {
                File.Delete(file);
                directory.Delete();
            }
            return;
        }

        if (plan.Phase == "freezing")
        {
            var next = plan.Members.FirstOrDefault(member => member.Phase == "staged");
            if (next is not null)
            {
                await CoordinatorColdSsh.Freeze(next.Prepared!, token);
                SetMember(plan, next with { Phase = "frozen" });
            }
            else if (plan.Members.All(member => member.Phase is "frozen" or "verified"))
                Save(plan, plan with { Phase = "installing", Detail = null });
            return;
        }

        if (plan.Phase == "audit-administrator")
        {
            foreach (var failed in plan.Members.Where(member => member.Phase == "failed"))
            {
                var authorized = configuration.Members.Single(member => member.Node == failed.Entry.Node);
                if (!await CoordinatorMigration.ConfirmParticipant(configuration, authorized, routing, token)) continue;
                SetMember(plan, failed with { Phase = "verified" });
                return;
            }
            if (plan.Members.All(member => member.Phase == "verified"))
                await migration.Finish(storage, routing, token);
            else await Cleanup(plan, token);
            return;
        }
        if (plan.Phase != "installing") return;
        var current = plan.Members.FirstOrDefault(member => member.Phase == "installing");
        if (current is not null)
        {
            var authorized = configuration.Members.Single(member => member.Node == current.Entry.Node);
            try { await CoordinatorColdSsh.Install(current.Prepared!, token); }
            catch (ColdInstallFailedException error)
            {
                Save(plan, plan with { Detail = error.Message, Members = plan.Members.Select(member =>
                    member == current ? member with { Phase = "failed" } : member).ToArray() });
                return;
            }
            if (await CoordinatorMigration.ConfirmParticipant(configuration, authorized, routing, token))
                SetMember(plan, current with { Phase = "verified", CleanupPending = true });
            return;
        }
        var frozen = plan.Members.FirstOrDefault(member => member.Phase == "frozen");
        if (frozen is not null)
        {
            foreach (var member in plan.Members.Where(member => member.Phase == "frozen"))
                await CoordinatorColdSsh.Freeze(member.Prepared!, token);
            // Save the sole outstanding step before submitting it to the detached installer.
            SetMember(plan, frozen with { Phase = "installing" });
            return;
        }
        if (plan.Members.All(member => member.Phase == "verified"))
            await migration.Finish(storage, routing, token);
        else if (plan.Members.Any(member => member.Phase == "failed"))
            Save(plan, plan with { Phase = "audit-administrator", Detail =
                "Восстановите отмеченные узлы по сохранённым журналам. Координатор проверит их возвращение автоматически." });
    }

    async Task Cleanup(ColdMigrationPlan plan, CancellationToken token)
    {
        if (plan.Phase == "complete")
        {
            try { CoordinatorRelease.RemoveColdSource(App.Dir, plan.Release); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            { Console.Error.WriteLine("pnt: очистка исходников холодного перехода: " + error.Message); }
        }
        var members = plan.Members.Where(member => member is { Phase: "verified", CleanupPending: true, Prepared: not null }).ToArray();
        if (members.Length == 0) return;
        var cleaned = new HashSet<Guid>();
        foreach (var member in members)
        {
            try
            {
                await CoordinatorColdSsh.Cleanup(member.Prepared!, token);
                cleaned.Add(member.Stage);
            }
            catch (Exception error) when (!token.IsCancellationRequested)
            {
                Console.Error.WriteLine($"pnt: очистка комплекта холодного перехода {member.Entry.Node}: {error.GetBaseException().Message}");
            }
        }
        if (cleaned.Count > 0)
            Save(plan, plan with { Members = plan.Members.Select(member => cleaned.Contains(member.Stage)
                ? member with { CleanupPending = false } : member).ToArray() });
    }

    static ColdMigrationPlan? Read(string? value) =>
        value is null ? null : JsonSerializer.Deserialize<ColdMigrationPlan>(value, App.Json) ??
            throw new InvalidDataException("Сохранённый план холодного перехода повреждён.");

    void Save(ColdMigrationPlan expected, ColdMigrationPlan next)
    {
        if (!db.ChangeColdPlan(Key, old =>
            Read(old) is { } previous && previous.Id == expected.Id && previous.Version == expected.Version
                ? JsonSerializer.Serialize(next with { Version = expected.Version + 1 }, App.Json) : null))
            throw new IOException("Состояние холодного перехода изменилось.");
    }

    void SetMember(ColdMigrationPlan plan, ColdMigrationMember member) =>
        Save(plan, plan with { Detail = null, Members = plan.Members.Select(item =>
            item.Entry.Node == member.Entry.Node ? member : item).ToArray() });
}

sealed partial class Store
{
    internal bool ChangeColdPlan(string key, Func<string?, string?> transform) => ChangeMeta(key, transform);
}
