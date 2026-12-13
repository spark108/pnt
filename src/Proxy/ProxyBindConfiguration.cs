using System.Text.RegularExpressions;
using Pnt.Tap;

namespace Pnt.Proxy;

sealed class ProxyBindConfiguration(string configPath, string? view, Func<CancellationToken, string, string[], Task<string>> run)
{
    const string DefaultConfig = "/etc/bind/named.conf";
    const string ManagedHeader = "// PNT managed proxy zones";
    const string ZonesMarker = "ZONES";
    const string ValidationMarker = "DNSSEC";
    static string ConfigPath => Environment.GetEnvironmentVariable("PNT_PROXY_BIND_CONFIG") ?? DefaultConfig;
    static string? View => Environment.GetEnvironmentVariable("PNT_PROXY_BIND_VIEW");
    static string[] LocalRndc(params string[] args) => ["-s", "127.0.0.1", .. args];
    string DirectoryPath => Path.GetDirectoryName(configPath)!;
    string ZonesPath => Path.Combine(DirectoryPath, "pnt-proxy-zones.conf");
    static Task<string> Run(CancellationToken token, string program, string[] args) =>
        TapAdapter.Run(token, TimeSpan.FromSeconds(12), program, args);

    internal static async Task<ProxyBindConfiguration?> Detect(bool explicitPort, CancellationToken token)
    {
        if (!OperatingSystem.IsLinux()) return null;
        var mode = Environment.GetEnvironmentVariable("PNT_PROXY_BIND_AUTO");
        if (mode == "0" || explicitPort && mode != "1") return null;
        var path = ConfigPath;
        if (!File.Exists(path)) return null;
        path = Path.GetFullPath(path);
        string status;
        try { status = await Run(token, "rndc", LocalRndc("status")); }
        catch (Exception error) when (error is IOException or System.ComponentModel.Win32Exception)
        {
            try { await Run(token, "systemctl", ["is-active", "--quiet", "named.service", "bind9.service"]); }
            catch (Exception inactive) when (inactive is IOException or System.ComponentModel.Win32Exception) { return null; }
            throw new IOException("BIND обнаружен, но локальный канал rndc недоступен: " + error.Message, error);
        }
        VerifyConfigPath(path, status);
        return new(path, View, Run);
    }

    internal static async Task Clear(CancellationToken token)
    {
        if (!OperatingSystem.IsLinux() || !File.Exists(ConfigPath)) return;
        var integration = new ProxyBindConfiguration(Path.GetFullPath(ConfigPath), View, Run);
        if (File.Exists(integration.ZonesPath) && File.ReadLines(integration.ZonesPath).FirstOrDefault() == ManagedHeader)
            await integration.Synchronize([], 0, token);
    }

    internal static void VerifyConfigPath(string expected, string status)
    {
        const string field = "configuration file:";
        var reported = status.Split('\n').FirstOrDefault(line => line.StartsWith(field, StringComparison.OrdinalIgnoreCase));
        var actual = reported?[field.Length..].Trim();
        if (!string.IsNullOrEmpty(actual) && !string.Equals(actual, expected, StringComparison.Ordinal))
            throw new IOException($"BIND использует {actual}. Укажите этот файл в PNT_PROXY_BIND_CONFIG.");
    }

    internal async Task Synchronize(string[] zones, int port, CancellationToken token)
    {
        var documents = ReadDocuments();
        var originalZones = documents.TryGetValue(ZonesPath, out var included) ? included : ReadFile(ZonesPath);
        if (originalZones is not null && !originalZones.StartsWith(ManagedHeader + "\n", StringComparison.Ordinal))
            throw new IOException($"Файл {ZonesPath} не принадлежит PNT.");

        var updated = documents.Where(file => file.Key != ZonesPath).ToDictionary(file => file.Key, file => Clean(file.Value));
        var managed = ManagedHeader + "\n";
        if (zones.Length != 0)
        {
            var effective = await run(token, "named-checkconf", ["-p", "-x", configPath]);
            UpdateSources(zones, updated, effective, originalZones, documents.Values.Any(HasZoneInclude));
            managed += ProxyDnsPolicy.BindZones(zones, port);
        }

        var changes = new List<Change>();
        if (originalZones != managed)
            changes.Add(new(ZonesPath, originalZones, managed));
        changes.AddRange(updated.Where(file => file.Value != documents[file.Key])
            .Select(file => new Change(file.Key, documents[file.Key], file.Value)));
        if (changes.Count == 0) return;
        var reload = true;
        if (zones.Length == 0)
        {
            string? status = null;
            try { status = await run(token, "rndc", LocalRndc("status")); }
            catch (Exception failure) when (failure is IOException or System.ComponentModel.Win32Exception)
            {
                try { await run(token, "systemctl", ["is-active", "--quiet", "named.service", "bind9.service"]); }
                catch (Exception inactive) when (inactive is IOException or System.ComponentModel.Win32Exception) { reload = false; }
                if (reload) throw;
            }
            if (status is not null) VerifyConfigPath(configPath, status);
        }

        var written = new List<Change>();
        var reloadAttempted = false;
        try
        {
            foreach (var change in changes)
            {
                await Replace(change.Path, change.Before, change.After, token);
                written.Add(change);
            }
            await run(token, "named-checkconf", [configPath]);
            if (reload)
            {
                reloadAttempted = true;
                await run(token, "rndc", LocalRndc("reconfig"));
            }
        }
        catch (Exception error)
        {
            var rollbackErrors = new List<string>();
            foreach (var change in written.AsEnumerable().Reverse())
            {
                try { await Replace(change.Path, change.After, change.Before, CancellationToken.None); }
                catch (Exception failure) { rollbackErrors.Add(failure.Message); }
            }
            if (reloadAttempted)
            {
                try { await run(CancellationToken.None, "rndc", LocalRndc("reconfig")); }
                catch (Exception failure) { rollbackErrors.Add(failure.Message); }
            }
            if (rollbackErrors.Count != 0)
                throw new IOException("Не удалось полностью восстановить конфигурацию BIND: " + string.Join(" · ", rollbackErrors), error);
            if (error is OperationCanceledException) throw;
            throw new IOException("BIND отклонил настройки PNT. Предыдущая конфигурация восстановлена. " + error.Message, error);
        }
        if (reload && originalZones != managed)
        {
            var previous = new Syntax(originalZones ?? "").Statements().Where(item => item.Name == "zone").Select(item => item.Argument);
            try
            {
                foreach (var zone in previous.Concat(zones).Distinct(StringComparer.OrdinalIgnoreCase))
                    await run(token, "rndc", string.IsNullOrWhiteSpace(view) ? LocalRndc("flushtree", zone) : LocalRndc("flushtree", zone, view));
            }
            catch (Exception error) when (error is IOException or System.ComponentModel.Win32Exception)
            { Console.Error.WriteLine("pnt: BIND: " + error.Message); }
        }
    }

    void UpdateSources(string[] zones, Dictionary<string, string> sources, string effective, string? originalZones, bool hadInclude)
    {
        var syntax = new Syntax(effective);
        var options = syntax.Find("options");
        var views = syntax.Statements().Where(item => item.Name == "view").ToArray();
        if (views.Length > 1 && string.IsNullOrWhiteSpace(view))
            throw new IOException("В BIND есть view. Укажите PNT_PROXY_BIND_VIEW для локальных запросов.");
        var effectiveView = string.IsNullOrWhiteSpace(view) ? views.SingleOrDefault() :
            syntax.Find("view", view) ?? throw new IOException($"В конфигурации BIND нет view «{view}».");
        if ((syntax.Find("recursion", scope: effectiveView) ?? syntax.Find("recursion", scope: options))?.Argument == "no")
            throw new IOException("В выбранной конфигурации BIND выключена рекурсия. Укажите view для локальных рекурсивных запросов.");

        var owned = hadInclude && originalZones is not null ? new Syntax(originalZones).Statements()
            .Where(item => item.Name == "zone").Select(item => item.Argument).ToHashSet(StringComparer.OrdinalIgnoreCase) : [];
        var declared = syntax.Statements(effectiveView).Where(item => item.Name == "zone" && !owned.Contains(item.Argument))
            .Select(item => item.Argument.TrimEnd('.')).Where(name => name.Length != 0).ToArray();
        foreach (var zone in zones)
            if (declared.FirstOrDefault(name => SameOrBelow(zone, name) || SameOrBelow(name, zone)) is { } conflict)
                throw new IOException($"Зона PNT «{zone}» пересекается с существующей зоной BIND «{conflict}».");

        var zoneInclude = Region(ZonesMarker, "include " + Quote(ZonesPath) + ";");
        if (effectiveView is null)
        {
            var local = Path.Combine(DirectoryPath, "named.conf.local");
            var destination = sources.ContainsKey(local) ? local : configPath;
            sources[destination] += zoneInclude;
        }
        else
        {
            var (path, _, source) = FindSource(sources, "view", effectiveView.Argument);
            sources[path!] = sources[path!].Insert(source!.Close, zoneInclude);
        }

        var validationMode = syntax.Find("dnssec-validation", scope: effectiveView) ?? syntax.Find("dnssec-validation", scope: options);
        if (validationMode?.Argument == "no") return;
        var block = effectiveView is null ? FindSource(sources, "options", allowMissing: true) :
            FindSource(sources, "view", effectiveView.Argument);
        var exceptions = string.Join(' ', zones.Select(zone => Quote(zone) + ";"));
        if (block.Source is null)
        {
            sources[configPath] += Region(ValidationMarker, "options { validate-except { " + exceptions + " }; };");
            return;
        }
        var configured = block.Syntax!.Find("validate-except", scope: block.Source);
        if (configured is not null)
        {
            var existing = block.Syntax.Values(configured).ToHashSet(StringComparer.OrdinalIgnoreCase);
            exceptions = string.Join(' ', zones.Where(zone => !existing.Contains(zone)).Select(zone => Quote(zone) + ";"));
            sources[block.Path!] = sources[block.Path!].Insert(configured.Close, Region(ValidationMarker, exceptions));
            return;
        }
        var inherited = syntax.Find("validate-except", scope: options);
        if (effectiveView is not null && inherited is not null)
        {
            var names = syntax.Values(inherited).Concat(zones).Distinct(StringComparer.OrdinalIgnoreCase);
            exceptions = string.Join(' ', names.Select(name => Quote(name) + ";"));
        }
        sources[block.Path!] = sources[block.Path!].Insert(block.Source.Close,
            Region(ValidationMarker, "validate-except { " + exceptions + " };"));
    }

    Dictionary<string, string> ReadDocuments()
    {
        var files = new Dictionary<string, string>(StringComparer.Ordinal);
        void Read(string path)
        {
            if (files.ContainsKey(path) || !Path.GetRelativePath(DirectoryPath, path).Split(Path.DirectorySeparatorChar).All(part => part != ".."))
                return;
            var contents = ReadFile(path) ?? throw new IOException($"Не найден файл конфигурации BIND {path}.");
            files.Add(path, contents);
            foreach (var include in new Syntax(contents).Includes())
            {
                var full = Path.GetFullPath(include, DirectoryPath);
                if (File.Exists(full)) Read(full);
            }
        }
        Read(configPath);
        return files;
    }

    static (string? Path, Syntax? Syntax, Statement? Source) FindSource(Dictionary<string, string> sources,
        string kind, string? name = null, bool allowMissing = false)
    {
        foreach (var (path, contents) in sources)
        {
            var syntax = new Syntax(contents);
            if (syntax.Find(kind, name) is { } block) return (path, syntax, block);
        }
        if (allowMissing) return (null, null, null);
        throw new IOException($"PNT не нашёл блок {kind} «{name}» в файлах конфигурации BIND.");
    }

    static bool SameOrBelow(string candidate, string parent) =>
        candidate.Equals(parent, StringComparison.OrdinalIgnoreCase) || candidate.EndsWith("." + parent, StringComparison.OrdinalIgnoreCase);
    static string Quote(string value) => "\"" + value.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
    static string Begin(string marker) => "// BEGIN PNT PROXY BIND " + marker;
    static string End(string marker) => "// END PNT PROXY BIND " + marker;
    static string Region(string marker, string payload) => "\n" + Begin(marker) + "\n" + payload + "\n" + End(marker) + "\n";
    static bool HasZoneInclude(string contents) => contents.Contains(Begin(ZonesMarker), StringComparison.Ordinal);
    static string Clean(string contents)
    {
        foreach (var marker in new[] { ZonesMarker, ValidationMarker })
        {
            var begin = contents.IndexOf(Begin(marker), StringComparison.Ordinal);
            var end = contents.IndexOf(End(marker), StringComparison.Ordinal);
            if (begin < 0 && end < 0) continue;
            if (begin < 0 || end < begin) throw new IOException("Повреждён блок PNT в конфигурации BIND.");
            var first = begin > 0 && contents[begin - 1] == '\n' ? begin - 1 : begin;
            var last = end + End(marker).Length;
            if (last < contents.Length && contents[last] == '\n') last++;
            contents = contents.Remove(first, last - first);
        }
        return contents;
    }

    record Change(string Path, string? Before, string? After);
    static string? ReadFile(string path) => File.Exists(path) ? File.ReadAllText(path) : null;

    async Task Replace(string path, string? expected, string? updated, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (new FileInfo(path).LinkTarget is not null)
            throw new IOException($"PNT не может изменять символьную ссылку BIND {path}.");
        if (ReadFile(path) != expected) throw new IOException($"Файл BIND изменился во время настройки: {path}.");
        if (updated is null) { File.Delete(path); return; }
        var temporary = path + ".pnt-" + Guid.NewGuid().ToString("N");
        try
        {
            if (expected is not null && OperatingSystem.IsLinux())
                await run(token, "cp", ["--preserve=mode,ownership", "--", path, temporary]);
            await File.WriteAllTextAsync(temporary, updated, token);
            if (expected is null && OperatingSystem.IsLinux())
                File.SetUnixFileMode(temporary, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
            if (ReadFile(path) != expected) throw new IOException($"Файл BIND изменился во время настройки: {path}.");
            File.Move(temporary, path, overwrite: expected is not null);
        }
        finally { File.Delete(temporary); }
    }

    sealed record Statement(string Name, string Argument, int Open, int EndIndex, int Close);

    sealed class Syntax(string contents)
    {
        static readonly Regex Lexer = new("""//[^\n]*|#[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|[{};]|[^\s{};"]+""", RegexOptions.Compiled);
        readonly Match[] tokens = Lexer.Matches(contents).Cast<Match>().Where(token => !token.Value.StartsWith("//") &&
            !token.Value.StartsWith("/*") && !token.Value.StartsWith('#')).ToArray();

        string Text(int index)
        {
            var value = tokens[index].Value;
            return value.StartsWith('"') ? Regex.Replace(value[1..^1], @"\\(.)", "$1") : value;
        }

        internal IEnumerable<string> Includes()
        {
            for (var i = 0; i + 2 < tokens.Length; i++)
                if (tokens[i].Value == "include" && tokens[i + 1].Value.StartsWith('"') && tokens[i + 2].Value == ";")
                    yield return Text(i + 1);
        }

        internal IEnumerable<Statement> Statements(Statement? scope = null)
        {
            var end = scope?.EndIndex ?? tokens.Length;
            var index = scope is null ? 0 : scope.Open + 1;
            while (index < end)
            {
                var start = index++;
                while (index < end && tokens[index].Value is not (";" or "{")) index++;
                if (index >= end) yield break;
                var name = tokens[start].Value;
                var argument = index > start + 1 ? Text(start + 1) : "";
                if (tokens[index].Value == ";")
                {
                    yield return new(name, argument, -1, index, tokens[index].Index);
                    index++;
                    continue;
                }
                var open = index++;
                var depth = 1;
                while (index < end && depth != 0)
                    depth += tokens[index++].Value switch { "{" => 1, "}" => -1, _ => 0 };
                if (depth != 0) throw new IOException("Некорректный блок в конфигурации BIND.");
                yield return new(name, argument, open, index - 1, tokens[index - 1].Index);
                if (index < end && tokens[index].Value == ";") index++;
            }
        }

        internal Statement? Find(string name, string? argument = null, Statement? scope = null) =>
            Statements(scope).FirstOrDefault(item => item.Name == name && (argument is null || item.Argument == argument));

        internal IEnumerable<string> Values(Statement list)
        {
            for (var i = list.Open + 1; i < list.EndIndex; i++)
                if (tokens[i].Value != ";") yield return Text(i);
        }
    }
}
