namespace Pnt;

internal sealed record StorageWebFiles(string Hash, IReadOnlyDictionary<string, byte[]> Files, long Updated);

internal sealed partial class StorageFileSystem
{
    const string WebParent = "/var/www";
    internal const string ActiveWebRoot = WebParent + "/html";
    const string LegacyActiveWebRoot = "/web/html";
    static readonly Guid webRootId = StorageSystemView.Id(ActiveWebRoot);
    readonly object webGate = new();
    readonly Func<StorageWebFiles?>? webFiles;
    WebView? webView;

    sealed record WebView(StorageWebFiles Snapshot, Dictionary<string, StorageSystemView.Resource> Entries,
        Dictionary<Guid, StorageFileInfo[]> Children);

    static string? ActiveWebPath(string path) => Within(path, ActiveWebRoot) ? path :
        Within(path, LegacyActiveWebRoot) ? ActiveWebRoot + path[LegacyActiveWebRoot.Length..] : null;

    StorageSystemView.Resource ResolveWebView(string path)
    {
        if (Named(path, ActiveWebRoot))
        {
            var parent = ReadMetadata(meta => meta.Resolve(StorageMetadata.SystemArea, StoragePath.Parse(WebParent)).Id);
            return systemView.Directory(ActiveWebRoot, parent);
        }
        return LoadWebView()?.Entries.GetValueOrDefault(path) ??
            throw new FileNotFoundException("Файл веб-панели PNT не найден.");
    }

    StorageFileInfo[] WebChildren(Guid directory) => LoadWebView()?.Children.GetValueOrDefault(directory) ?? [];

    WebView? LoadWebView()
    {
        var snapshot = webFiles?.Invoke();
        if (snapshot is null) return null;
        var current = Volatile.Read(ref webView);
        if (ReferenceEquals(current?.Snapshot, snapshot)) return current;
        lock (webGate)
        {
            if (ReferenceEquals(webView?.Snapshot, snapshot)) return webView;
            var entries = new Dictionary<string, StorageSystemView.Resource>(StringComparer.OrdinalIgnoreCase);
            foreach (var (name, content) in snapshot.Files)
            {
                var path = ActiveWebRoot + '/' + name;
                string[] parts;
                try { parts = StoragePath.Parse(path); }
                catch (ArgumentException error) { throw InvalidWebPath(name, error); }
                if (parts.Length <= 3 || !string.Equals(LogicalPath(parts), path, StringComparison.Ordinal))
                    throw InvalidWebPath(name);
                var directory = ActiveWebRoot;
                for (var i = 3; i < parts.Length - 1; i++)
                {
                    var child = directory + '/' + parts[i];
                    if (!entries.TryGetValue(child, out var existing))
                        entries.Add(child, systemView.Directory(child, StorageSystemView.Id(directory)));
                    else if (!existing.Info.Entry.Directory || !string.Equals(existing.Path, child, StringComparison.Ordinal))
                        throw InvalidWebPath(name);
                    directory = child;
                }
                if (entries.ContainsKey(path)) throw InvalidWebPath(name);
                entries.Add(path, systemView.File(path, content, snapshot.Updated));
            }
            var children = entries.Values.GroupBy(value => value.Info.Entry.Parent!.Value)
                .ToDictionary(group => group.Key, group => group.Select(value => value.Info).ToArray());
            var next = new WebView(snapshot, entries, children);
            Volatile.Write(ref webView, next);
            return next;
        }
    }

    static InvalidDataException InvalidWebPath(string path, Exception? inner = null) =>
        new("Недопустимое имя в комплекте веб-панели PNT: " + path, inner);
}
