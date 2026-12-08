using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Pnt;

internal sealed class StorageFuseLibrary : IDisposable
{
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] internal delegate int Stat(IntPtr name, ulong handle,
        out int directory, out long size, out long modified);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] internal delegate int Open(IntPtr path, int directory, out ulong handle);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] internal delegate int Read(ulong handle, IntPtr output, int size, long offset);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] internal delegate int Entry(ulong handle, long offset, IntPtr output, int size);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] internal delegate void Close(ulong handle);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate IntPtr MountNative([MarshalAs(UnmanagedType.LPUTF8Str)] string path,
        IntPtr callbacks, out int error);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] internal delegate int RunNative(IntPtr session);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] internal delegate void EndNative(IntPtr session);

    readonly IntPtr library;
    readonly MountNative mount;
    internal readonly RunNative Run;
    internal readonly EndNative Stop;
    internal readonly EndNative Finish;

    internal StorageFuseLibrary(string directory)
    {
        using var resource = typeof(StorageFuseLibrary).Assembly.GetManifestResourceStream("pnt.storage.fuse3") ??
            throw new IOException("В сборку PNT не включён адаптер FUSE3.");
        using var content = new MemoryStream();
        resource.CopyTo(content);
        var bytes = content.ToArray();
        var hash = SHA256.HashData(bytes);
        var target = Path.Combine(directory, "fuse3-" + Convert.ToHexStringLower(hash) + ".so");
        if (!File.Exists(target))
        {
            var temporary = target + "." + Guid.NewGuid().ToString("N") + ".part";
            try
            {
                using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    file.Write(bytes);
                    file.Flush(flushToDisk: true);
                }
                StorageDisk.Publish(temporary, target);
                StorageDisk.SyncDirectory(directory);
            }
            finally { File.Delete(temporary); }
        }
        if ((File.GetAttributes(target) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Адаптер FUSE3 подменён ссылкой.");
        using (var file = File.OpenRead(target))
            if (!SHA256.HashData(file).SequenceEqual(hash)) throw new IOException("Контрольная сумма адаптера FUSE3 не совпадает.");
        library = NativeLibrary.Load(target);
        try
        {
            mount = Export<MountNative>("pnt_fuse_mount");
            Run = Export<RunNative>("pnt_fuse_run");
            Stop = Export<EndNative>("pnt_fuse_stop");
            Finish = Export<EndNative>("pnt_fuse_finish");
        }
        catch { NativeLibrary.Free(library); throw; }
    }

    T Export<T>(string name) where T : Delegate => Marshal.GetDelegateForFunctionPointer<T>(NativeLibrary.GetExport(library, name));

    internal IntPtr Mount(string path, IntPtr callbacks)
    {
        var session = mount(path, callbacks, out var error);
        return session != IntPtr.Zero ? session : throw new IOException("FUSE3: " + new Win32Exception(error).Message);
    }

    public void Dispose() => NativeLibrary.Free(library);
}

internal sealed class StorageFuseMount : IDisposable
{
    sealed record Descriptor(StorageRead? File, string[]? Directory);
    readonly Dictionary<ulong, Descriptor> descriptors = new();
    readonly StorageControl core;
    readonly StorageNetwork network;
    readonly StorageFuseLibrary library;
    readonly string area;
    readonly CancellationTokenSource lifetime = new();
    readonly Delegate[] delegates;
    readonly IntPtr callbacks;
    readonly IntPtr session;
    readonly Task<int> work;
    ulong next;

    internal StorageFuseMount(StorageControl core, StorageNetwork network, StorageFuseLibrary library, string area, string path)
    {
        this.core = core;
        this.network = network;
        this.library = library;
        this.area = area;
        delegates = [new StorageFuseLibrary.Stat(Stat), new StorageFuseLibrary.Open(Open), new StorageFuseLibrary.Read(Read),
            new StorageFuseLibrary.Entry(Entry), new StorageFuseLibrary.Close(Close)];
        callbacks = Marshal.AllocHGlobal(IntPtr.Size * delegates.Length);
        try
        {
            for (var i = 0; i < delegates.Length; i++)
                Marshal.WriteIntPtr(callbacks, i * IntPtr.Size, Marshal.GetFunctionPointerForDelegate(delegates[i]));
            session = library.Mount(path, callbacks);
            work = Task.Factory.StartNew(() => library.Run(session), CancellationToken.None, TaskCreationOptions.LongRunning,
                TaskScheduler.Default);
        }
        catch
        {
            if (session != IntPtr.Zero) { library.Stop(session); library.Finish(session); }
            Marshal.FreeHGlobal(callbacks);
            lifetime.Dispose();
            throw;
        }
    }

    internal bool Running => !work.IsCompleted;

    int Stat(IntPtr pointer, ulong handle, out int directory, out long size, out long modified)
    {
        directory = 0;
        size = modified = 0;
        try
        {
            if (handle != 0 && descriptors.TryGetValue(handle, out var descriptor))
            {
                directory = descriptor.Directory is not null ? 1 : 0;
                size = descriptor.File?.Version.Size ?? 0;
                modified = (descriptor.File?.Version.Created ?? 0) / 1000;
                return 0;
            }
            var path = Decode(pointer);
            var item = core.UseFiles(files => files.Stat(area, path), lifetime.Token);
            directory = item.Entry.Directory ? 1 : 0;
            var version = item.Heads.FirstOrDefault();
            size = version?.Size ?? 0;
            modified = (version?.Created ?? 0) / 1000;
            return 0;
        }
        catch (Exception error) { return Failure(error); }
    }

    int Open(IntPtr pointer, int directory, out ulong handle)
    {
        handle = 0;
        try
        {
            var path = Decode(pointer);
            if (descriptors.Count >= 4096) return -24;
            var value = core.UseFiles(files => directory != 0
                ? new Descriptor(null, [".", "..", .. files.List(area, path).Select(item => item.Entry.Name)])
                : new Descriptor(files.Open(area, path), null), lifetime.Token);
            handle = ++next;
            descriptors.Add(handle, value);
            return 0;
        }
        catch (Exception error) { return Failure(error); }
    }

    int Read(ulong handle, IntPtr output, int size, long offset)
    {
        try
        {
            if (!descriptors.TryGetValue(handle, out var entry) || entry.File is not { } file) return -9;
            if (offset < 0 || size < 0 || size > 1024 * 1024) return -22;
            if (offset >= file.Version.Size || size == 0) return 0;
            return core.ReadMounted(file, offset, size, output, network, lifetime.Token).GetAwaiter().GetResult();
        }
        catch (Exception error) { return Failure(error); }
    }

    int Entry(ulong handle, long offset, IntPtr output, int size)
    {
        try
        {
            if (!descriptors.TryGetValue(handle, out var entry) || entry.Directory is not { } names) return -9;
            if (offset < 0) return -22;
            if (offset >= names.Length) return 0;
            var encoded = Encoding.UTF8.GetBytes(names[offset]);
            if (encoded.Length >= size) return -36;
            Marshal.Copy(encoded, 0, output, encoded.Length);
            Marshal.WriteByte(output, encoded.Length, 0);
            return 1;
        }
        catch (Exception error) { return Failure(error); }
    }

    void Close(ulong handle) => descriptors.Remove(handle);
    static string Decode(IntPtr pointer) => Marshal.PtrToStringUTF8(pointer) ?? throw new ArgumentException("Путь не задан.");
    static int Failure(Exception error) => error switch
    {
        FileNotFoundException or DirectoryNotFoundException => -2,
        UnauthorizedAccessException => -13,
        ArgumentException => -22,
        OperationCanceledException => -4,
        _ => -5
    };

    public void Dispose()
    {
        lifetime.Cancel();
        library.Stop(session);
        try { work.GetAwaiter().GetResult(); }
        finally
        {
            library.Finish(session);
            Marshal.FreeHGlobal(callbacks);
            lifetime.Dispose();
            GC.KeepAlive(delegates);
        }
    }
}
