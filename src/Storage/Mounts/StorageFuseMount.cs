using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Pnt.Storage;

internal sealed class StorageFuseLibrary : IDisposable
{
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] internal delegate int Stat(IntPtr name, ulong handle,
        out int mode, out long size, out long modified);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] internal delegate int Open(IntPtr path, int flags, out ulong handle);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] internal delegate int Read(ulong handle, IntPtr output, int size, long offset);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] internal delegate int Entry(ulong handle, long offset, IntPtr output, int size);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] internal delegate void Close(ulong handle);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] internal delegate int Change(int operation, IntPtr path, IntPtr target, ulong handle, long argument);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] internal delegate int Space(out long total, out long free);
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
    const int DirectoryFlag = 1, WriteFlag = 2, CreateFlag = 4, TruncateFlag = 8, AppendFlag = 16;
    enum FileOperation { Flush, Resize, MakeDirectory, RemoveFile, RemoveDirectory, Rename }
    sealed record Descriptor(StorageMountedFile? File, string[]? Directory, bool Write, bool Append);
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
            new StorageFuseLibrary.Entry(Entry), new StorageFuseLibrary.Close(Close), new StorageFuseLibrary.Read(Write),
            new StorageFuseLibrary.Change(Change), new StorageFuseLibrary.Space(Space)];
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

    int Stat(IntPtr pointer, ulong handle, out int mode, out long size, out long modified)
    {
        mode = 0;
        size = modified = 0;
        try
        {
            if (handle != 0 && descriptors.TryGetValue(handle, out var descriptor))
            {
                var info = descriptor.File?.Info;
                mode = Mode(descriptor.Directory is not null, info?.Version.Profile == StorageSystemLocalFiles.Profile);
                size = info?.Size ?? 0;
                modified = (info?.Version.Created ?? 0) / 1000;
                return 0;
            }
            var path = Decode(pointer);
            var item = core.UseFiles(files => files.Stat(area, path, token: lifetime.Token), lifetime.Token);
            mode = Mode(item.Entry.Directory, StorageSystemLocalFiles.IsRestricted(item));
            var version = item.Heads.FirstOrDefault();
            size = version?.Size ?? 0;
            modified = (version?.Created ?? item.Created) / 1000;
            return 0;
        }
        catch (Exception error) { return Failure(error); }
    }

    bool ReadOnly => area == "system" || core.AuditReadOnly;

    int Mode(bool directory, bool ownerOnly) => (directory ? 0x4000 : 0x8000) |
        (ownerOnly ? 0x100 : ReadOnly ? (directory ? 0x16d : 0x124) : (directory ? 0x1ff : 0x1b6));

    int Open(IntPtr pointer, int flags, out ulong handle)
    {
        handle = 0;
        try
        {
            var path = Decode(pointer);
            if (descriptors.Count >= 4096) return -24;
            var write = (flags & WriteFlag) != 0;
            if ((write || (flags & (CreateFlag | TruncateFlag)) != 0) && ReadOnly) return -30;
            if ((flags & CreateFlag) != 0)
                core.UseFilesAsync(files => files.Write(area, path, Stream.Null, null, lifetime.Token, network, createOnly: true),
                    lifetime.Token).GetAwaiter().GetResult();
            var value = (flags & DirectoryFlag) != 0
                ? new Descriptor(null, core.UseFiles(files => new[] { ".", ".." }.Concat(files.List(area, path)
                    .Select(item => item.Entry.Name)).ToArray(), lifetime.Token), false, false)
                : new Descriptor(OpenFile(path), null, write, (flags & AppendFlag) != 0);
            if ((flags & TruncateFlag) != 0) { value.File!.Resize(0); value.File.Flush(); }
            handle = ++next;
            descriptors.Add(handle, value);
            return 0;
        }
        catch (Exception error) { return Failure(error); }
    }

    StorageMountedFile OpenFile(string path) => new(core, network, area,
        core.UseFiles(files => files.Open(area, path, token: lifetime.Token), lifetime.Token), lifetime.Token);

    int Read(ulong handle, IntPtr output, int size, long offset)
    {
        try
        {
            if (!descriptors.TryGetValue(handle, out var entry) || entry.File is not { } file) return -9;
            if (offset < 0 || size < 0 || size > 1024 * 1024) return -22;
            return file.Read(output, offset, size);
        }
        catch (Exception error) { return Failure(error); }
    }

    int Write(ulong handle, IntPtr input, int size, long offset)
    {
        try
        {
            if (!descriptors.TryGetValue(handle, out var descriptor) || descriptor.File is not { } file || !descriptor.Write)
                return -9;
            return file.Write(input, offset, size, descriptor.Append);
        }
        catch (Exception error) { return Failure(error); }
    }

    int Change(int operation, IntPtr path, IntPtr target, ulong handle, long argument)
    {
        try
        {
            switch ((FileOperation)operation)
            {
                case FileOperation.Flush:
                    if (descriptors.TryGetValue(handle, out var descriptor)) descriptor.File?.Flush();
                    break;
                case FileOperation.Resize:
                    if (ReadOnly) return -30;
                    if (descriptors.TryGetValue(handle, out var opened) && opened.File is { } existing)
                        existing.Resize(argument);
                    else
                    {
                        using var file = OpenFile(Decode(path));
                        file.Resize(argument);
                        file.Flush();
                    }
                    break;
                case FileOperation.MakeDirectory:
                    core.UseFiles(files => files.Mkdir(area, Decode(path)), lifetime.Token);
                    break;
                case FileOperation.RemoveFile:
                case FileOperation.RemoveDirectory:
                    core.UseFiles(files =>
                    {
                        files.Remove(area, Decode(path), false, directory: (FileOperation)operation == FileOperation.RemoveDirectory);
                        return true;
                    }, lifetime.Token);
                    break;
                case FileOperation.Rename:
                    core.UseFiles(files => files.Move(area, Decode(path), Decode(target), replace: argument == 0), lifetime.Token);
                    break;
                default: return -22;
            }
            return 0;
        }
        catch (Exception error) { return Failure(error); }
    }

    int Space(out long total, out long free)
    {
        total = free = 0;
        try { (total, free) = core.MountedSpace(area, lifetime.Token); return 0; }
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

    void Close(ulong handle)
    {
        if (descriptors.Remove(handle, out var descriptor)) descriptor.File?.Dispose();
    }
    static string Decode(IntPtr pointer) => Marshal.PtrToStringUTF8(pointer) ?? throw new ArgumentException("Путь не задан.");
    static int Failure(Exception error) => error switch
    {
        FileNotFoundException or DirectoryNotFoundException => -2,
        StoragePathOccupiedException => -17,
        StorageDirectoryNotEmptyException => -39,
        StorageWriteConflictException => -11,
        StorageCapacityException => -28,
        StorageAuditReadOnlyException => -30,
        UnauthorizedAccessException => -13,
        ArgumentException or OverflowException => -22,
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
            foreach (var descriptor in descriptors.Values) descriptor.File?.Dispose();
            library.Finish(session);
            Marshal.FreeHGlobal(callbacks);
            lifetime.Dispose();
            GC.KeepAlive(delegates);
        }
    }
}
