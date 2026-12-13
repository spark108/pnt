using System.Text.Json;
using Pnt.Core;

namespace Pnt.Storage;

internal sealed record StorageDeviceSnapshot(byte[] Content, long? Modified = null)
{
    internal static StorageDeviceSnapshot Json<T>(T value, long? modified = null) =>
        new(JsonSerializer.SerializeToUtf8Bytes(value, App.Json), modified);
}

internal sealed record StorageDevice(string Name, bool ClusterReadable, Func<StorageDeviceSnapshot> ReadLocal,
    Func<string, StorageDeviceSnapshot?>? ReadCached = null,
    Func<string, CancellationToken, Task<StorageDeviceSnapshot>>? ReadRemote = null)
{
    internal const int MaximumBytes = 1024 * 1024;

    // A registration belongs to the service. Client requests never choose a host path.
    internal static StorageDevice MapLocalFile(string name, string hostPath)
    {
        var source = new StorageSystemLocalFiles.Source(StorageFileSystem.LocalDevicePath(name), Path.GetFullPath(hostPath));
        return new(name, ClusterReadable: false, () =>
        {
            var snapshot = StorageSystemLocalFiles.Snapshot.Describe(source) ?? throw new FileNotFoundException("Локальное устройство PNT недоступно.");
            if (snapshot.Size > MaximumBytes) throw new IOException("Файл устройства PNT слишком большой.");
            using var stream = new MemoryStream((int)snapshot.Size);
            foreach (var chunk in snapshot.Read(0, null, default)) stream.Write(chunk.Span);
            return new(stream.ToArray(), snapshot.Modified);
        });
    }

    internal static StorageDevice[] Validate(IEnumerable<StorageDevice> devices)
    {
        var list = devices.ToArray();
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var device in list)
        {
            if (!ValidName(device.Name) || !names.Add(device.Name) || device.ReadLocal is null)
                throw new ArgumentException("Недопустимое имя или повторная регистрация устройства PNT.");
            _ = StoragePath.Name(device.Name);
        }
        return list;
    }

    internal static bool ValidName(string name) => name is { Length: > 0 and <= 64 } && name != "cluster" &&
        (char.IsAsciiLetterLower(name[0]) || char.IsAsciiDigit(name[0])) &&
        name.All(value => char.IsAsciiLetterLower(value) || char.IsAsciiDigit(value) || value is '-' or '_');
}

internal sealed partial class StorageFileSystem
{
    const string DeviceRoot = "/dev";
    const string ClusterDevices = DeviceRoot + "/cluster";
    readonly Func<Node[]> deviceMembers;
    readonly Func<StorageDevice[]> devices;
    readonly long deviceCreated = App.Now;

    internal static string LocalDevicePath(string name)
    {
        var canonical = name.ToLowerInvariant();
        return StorageDevice.ValidName(canonical) ? DeviceRoot + '/' + canonical : throw DeviceNotFound();
    }

    internal static string ClusterDevicePath(string name, string id)
    {
        var canonical = name.ToLowerInvariant();
        return StorageDevice.ValidName(canonical) && ValidDeviceNode(id)
            ? ClusterDeviceDirectoryPath(canonical) + '/' + id.ToLowerInvariant() : throw DeviceNotFound();
    }

    static string ClusterDeviceDirectoryPath(string name) => ClusterDevices + '/' + name;

    static bool ValidDeviceNode(string id) => id.Length == 16 && id.All(char.IsAsciiHexDigit);

    static string? LocalDeviceName(string[] parts) => parts is [var dev, var name] && Named(dev, "dev") && !Named(name, "cluster")
        ? name : null;

    static (string Name, string Node)? ClusterDeviceMember(string[] parts) => parts is [var dev, var cluster, var name, var id] &&
        Named(dev, "dev") && Named(cluster, "cluster") ? (name, id) : null;

    static FileNotFoundException DeviceNotFound() => new("Устройство или узел PNT не найден.");

    StorageDevice RegisteredDevice(string name, bool cluster = false) =>
        devices().FirstOrDefault(device => Named(name, device.Name) && (!cluster || device.ClusterReadable)) ?? throw DeviceNotFound();

    IEnumerable<string> DeviceMembers() => deviceMembers().Where(member => !member.Removed && ValidDeviceNode(member.Id))
        .Select(member => member.Id.ToLowerInvariant()).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal);

    bool IsDeviceMember(string id) => deviceMembers().Any(member => !member.Removed && Named(member.Id, id));

    string ResolveDeviceNode(string id)
    {
        var canonical = ValidDeviceNode(id) ? id.ToLowerInvariant() : throw DeviceNotFound();
        return IsDeviceMember(canonical) ? canonical : throw DeviceNotFound();
    }

    StorageSystemView.Resource DeviceResource(string path, StorageDeviceSnapshot snapshot)
    {
        if (snapshot.Content.Length > StorageDevice.MaximumBytes) throw new IOException("Ответ устройства PNT слишком большой.");
        return systemView.File(path, snapshot.Content, snapshot.Modified ?? deviceCreated);
    }

    StorageSystemView.Resource DescribeLocalDevice(StorageDevice device)
    {
        var path = LocalDevicePath(device.Name);
        try { return DeviceResource(path, device.ReadLocal()); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        { return DeviceResource(path, new([])); }
    }

    StorageSystemView.Resource DescribeClusterDevice(StorageDevice device, string id)
    {
        var path = ClusterDevicePath(device.Name, id);
        try
        {
            var snapshot = id == node ? device.ReadLocal() : device.ReadCached?.Invoke(id);
            return DeviceResource(path, snapshot ?? new([]));
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        { return DeviceResource(path, new([])); }
    }

    StorageSystemView.Resource OpenLocalDevice(string name, bool clusterReadable = false)
    {
        var device = RegisteredDevice(name, clusterReadable);
        return DeviceResource(LocalDevicePath(device.Name), device.ReadLocal());
    }

    internal byte[] ReadExportableDevice(string name) => OpenLocalDevice(name, clusterReadable: true).Content!;

    async Task<StorageSystemView.Resource> OpenClusterDevice(string name, string id, Guid? version, CancellationToken token)
    {
        var device = RegisteredDevice(name, cluster: true);
        var canonical = ResolveDeviceNode(id);
        var path = ClusterDevicePath(device.Name, canonical);
        if (canonical == node) return DeviceResource(path, device.ReadLocal());
        if (version is not null) return DescribeClusterDevice(device, canonical);
        var read = device.ReadRemote ?? throw new IOException("Кластерное устройство PNT недоступно.");
        var snapshot = await read(canonical, token).ConfigureAwait(false);
        if (!IsDeviceMember(canonical)) throw DeviceNotFound();
        return DeviceResource(path, snapshot);
    }

    StorageSystemView.Resource DeviceDirectory(StorageDevice device) =>
        systemView.Directory(ClusterDeviceDirectoryPath(device.Name), StorageSystemView.Id(ClusterDevices));

    StorageSystemView.Resource? DeviceDirectory(Guid id) => devices().Where(device => device.ClusterReadable)
        .Where(device => StorageSystemView.Id(ClusterDeviceDirectoryPath(device.Name)) == id).Select(DeviceDirectory).SingleOrDefault();

    StorageSystemView.Resource ResolveDeviceView(string[] parts, string path, bool includeLocal)
    {
        if (Named(path, DeviceRoot)) return SystemDirectory(DeviceRoot, includeLocal);
        if (Named(path, ClusterDevices)) return SystemDirectory(ClusterDevices, includeLocal);
        if (LocalDeviceName(parts) is { } local) return DescribeLocalDevice(RegisteredDevice(local, cluster: !includeLocal));
        if (parts is [_, var cluster, var name] && Named(cluster, "cluster")) return DeviceDirectory(RegisteredDevice(name, cluster: true));
        if (ClusterDeviceMember(parts) is { } member)
            return DescribeClusterDevice(RegisteredDevice(member.Name, cluster: true), ResolveDeviceNode(member.Node));
        throw DeviceNotFound();
    }

    StorageFileInfo[] DeviceChildren(string path, bool includeLocal) => path switch
    {
        DeviceRoot => [SystemDirectory(ClusterDevices, includeLocal).Info,
            .. devices().Where(device => includeLocal || device.ClusterReadable).OrderBy(device => device.Name, StringComparer.Ordinal)
                .Select(device => DescribeLocalDevice(device).Info)],
        ClusterDevices => devices().Where(device => device.ClusterReadable).OrderBy(device => device.Name, StringComparer.Ordinal)
            .Select(device => DeviceDirectory(device).Info).ToArray(),
        _ => ClusterEntries(RegisteredDevice(path[(ClusterDevices.Length + 1)..], cluster: true))
    };

    StorageFileInfo[] ClusterEntries(StorageDevice device) => DeviceMembers()
        .Select(member => DescribeClusterDevice(device, member).Info).ToArray();
}
