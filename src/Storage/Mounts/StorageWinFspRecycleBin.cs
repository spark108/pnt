#if PNT_WINFSP
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;
using FileInfo = Fsp.Interop.FileInfo;

namespace Pnt.Storage;

[SupportedOSPlatform("windows")]
internal sealed partial class StorageWinFspMount
{
    sealed partial class FileSystem
    {
        const string RecycleRoot = "$RECYCLE.BIN";
        const string DesktopIni = "desktop.ini";
        const int MaxShellFileSize = 65_536;
        static readonly TimeSpan ShellMetadataGrace = TimeSpan.FromSeconds(15);
        static readonly StringComparer WindowsNames = StringComparer.OrdinalIgnoreCase;
        static readonly char[] InvalidWindowsNameChars = System.IO.Path.GetInvalidFileNameChars();
        static readonly byte[] RecycleRootSecurity = RecycleSecurity("O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1201ad;;;BU)");
        static readonly byte[] DesktopIniContent = Encoding.ASCII.GetBytes("[.ShellClassInfo]\r\nCLSID={645FF040-5081-101B-9F08-00AA002F954E}\r\n" +
            "LocalizedResourceName=@%SystemRoot%\\system32\\shell32.dll,-8964\r\n");
        readonly object shellGate = new();
        readonly Dictionary<string, (bool InfoCreated, long Until)> shellMetadata = new(WindowsNames);
        internal string RecycleVolume { get; set; } = "";

        readonly record struct RecyclePath(string? Owner, string? Name, string Relative = "", bool Invalid = false)
        {
            internal bool Info => Name?.StartsWith("$I", StringComparison.OrdinalIgnoreCase) == true;
            internal bool Payload => Name?.StartsWith("$R", StringComparison.OrdinalIgnoreCase) == true;
            internal bool Ini => WindowsNames.Equals(Name, DesktopIni);
            internal string PayloadName => "$R" + Name![2..];
            internal string Key => Owner + "\\" + PayloadName;
        }

        sealed class RecycleHandle(RecyclePath path, string? owner, uint access, StorageTrashItem? item = null,
            StorageFileInfo? entry = null, StorageMountedFile? file = null)
        {
            internal RecyclePath Path { get; } = path;
            internal string? Owner { get; } = owner;
            internal uint Access { get; } = access;
            internal StorageTrashItem? Item { get; } = item;
            internal StorageFileInfo? Entry { get; } = entry;
            internal StorageMountedFile? File { get; } = file;
            internal int ShellLength;
            internal bool Restored;
        }

        static string? OperationOwner()
        {
            var pid = (uint)GetOperationProcessId();
            if (pid == 0) return null;
            using var process = OpenProcess(0x1000, false, pid); // PROCESS_QUERY_LIMITED_INFORMATION
            if (process.IsInvalid || !OpenProcessToken(process, 0x0008, out var token)) return null; // TOKEN_QUERY
            using (token)
            using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
                return identity.User?.Value;
        }

        [DllImport("kernel32.dll", ExactSpelling = true)]
        static extern SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, uint processId);

        [DllImport("advapi32.dll", ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);

        bool TryVirtualRecyclePath(string fileName, out RecyclePath path)
        {
            if (!TryRecyclePath(fileName, out path)) return false;
            try
            {
                // A pre-existing ordinary folder stays accessible until it is moved out of the way.
                core.UseFiles(files => files.Stat(area.Name, "/" + RecycleRoot, token: token), token);
                return false;
            }
            catch (FileNotFoundException) { return true; }
        }

        static bool TryRecyclePath(string fileName, out RecyclePath path)
        {
            path = default;
            var input = fileName.AsSpan().TrimStart('\\').TrimStart('/');
            if (!input.StartsWith(RecycleRoot, StringComparison.OrdinalIgnoreCase) ||
                input.Length > RecycleRoot.Length && input[RecycleRoot.Length] is not ('\\' or '/')) return false;
            var parts = Portable(fileName).Trim('/').Split('/');
            if (parts.Length == 1) return true;
            if (!parts[1].StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
            {
                path = WindowsNames.Equals(parts[1], DesktopIni) && parts.Length == 2 ? new(null, DesktopIni) : new(null, null, Invalid: true);
                return true;
            }
            string owner;
            try { owner = new SecurityIdentifier(parts[1]).Value; }
            catch (ArgumentException) { path = new(null, null, Invalid: true); return true; }
            if (parts.Length == 2) { path = new(owner, null); return true; }
            var name = parts[2];
            var relative = string.Join('/', parts.Skip(3));
            path = new(owner, name, relative);
            var validName = name.Length > 2 && ValidRecycleName(name) && (path.Info || path.Payload);
            if ((!validName && !path.Ini) || parts.Length > 3 && (!path.Payload || parts.Skip(3).Any(part => !ValidRecycleName(part))))
                path = path with { Invalid = true };
            return true;
        }

        static bool ValidRecycleName(string value) => value.Length is > 0 and <= 255 && value is not ("." or "..") &&
            value.IndexOfAny(InvalidWindowsNameChars) < 0;

        static byte[] RecycleSecurity(RecyclePath path) => path.Owner is not { } owner ? RecycleRootSecurity :
            RecycleSecurity($"O:{owner}G:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{owner})");

        static byte[] RecycleSecurity(string sddl)
        {
            var descriptor = new RawSecurityDescriptor(sddl);
            var buffer = new byte[descriptor.BinaryLength];
            descriptor.GetBinaryForm(buffer, 0);
            return buffer;
        }

        StorageTrashItem[] ListOwnedTrash(string owner) => core.UseFiles(files => files.ListWindowsTrash(area.Name, owner), token);

        StorageTrashItem? FindRecycle(RecyclePath path, bool duringCreate = false)
        {
            var item = ListOwnedTrash(path.Owner!).FirstOrDefault(item => WindowsNames.Equals(item.WindowsName, path.PayloadName));
            return item is not null && (!path.Info || duringCreate || ShellInfoVisible(path)) ? item : null;
        }

        bool ShellInfoVisible(RecyclePath path)
        {
            lock (shellGate)
                return !shellMetadata.TryGetValue(path.Key, out var state) || state.InfoCreated || state.Until <= Environment.TickCount64;
        }

        void MarkShellInfo(RecyclePath path, bool created)
        {
            var now = Environment.TickCount64;
            lock (shellGate)
            {
                foreach (var key in shellMetadata.Where(pair => pair.Value.Until <= now).Select(pair => pair.Key).ToArray())
                    shellMetadata.Remove(key);
                // Explorer may create the $I file either before or after moving the payload.
                if (created || !shellMetadata.ContainsKey(path.Key))
                    shellMetadata[path.Key] = (created, now + (long)ShellMetadataGrace.TotalMilliseconds);
            }
        }

        static FileInfo ShellInfo(bool directory, int length = 0, long modified = 0)
        {
            var time = Time(modified);
            return new()
            {
                FileAttributes = (uint)(FileAttributes.Hidden | FileAttributes.System | (directory ? FileAttributes.Directory : FileAttributes.Archive)),
                FileSize = (ulong)length,
                AllocationSize = ((ulong)length + 4095) & ~4095UL,
                CreationTime = time,
                LastAccessTime = time,
                LastWriteTime = time,
                ChangeTime = time
            };
        }

        byte[] IndexContents(StorageTrashItem item)
        {
            var originalPath = RecycleVolume + item.Path.TrimStart('/').Replace('/', '\\') + "\0";
            var data = new byte[28 + Encoding.Unicode.GetByteCount(originalPath)];
            BinaryPrimitives.WriteUInt64LittleEndian(data, 2);
            BinaryPrimitives.WriteInt64LittleEndian(data.AsSpan(8), item.Size);
            BinaryPrimitives.WriteUInt64LittleEndian(data.AsSpan(16), Time(item.DeletedAt));
            BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(24), originalPath.Length);
            Encoding.Unicode.GetBytes(originalPath, data.AsSpan(28));
            return data;
        }

        FileInfo RecycleInfo(RecycleHandle handle)
        {
            if (handle.Entry is { } entry) return Info(entry, handle.File);
            if (handle.Path.Name is null) return ShellInfo(directory: true);
            if (handle.Path.Ini) return ShellInfo(directory: false, DesktopIniContent.Length);
            var item = handle.Item ?? FindRecycle(handle.Path);
            return item is null ? ShellInfo(directory: false, handle.ShellLength) : ShellInfo(directory: false, IndexContents(item).Length, item.DeletedAt);
        }

        int GetRecycleSecurityByName(RecyclePath path, out uint attributes, ref byte[] descriptor)
        {
            attributes = 0;
            if (area.Id == StorageMetadata.SystemArea || path.Invalid) return STATUS_OBJECT_NAME_NOT_FOUND;
            StorageTrashItem? item = null;
            StorageFileInfo? entry = null;
            if (path.Info || path.Payload)
            {
                item = FindRecycle(path);
                if (item is null) return STATUS_OBJECT_NAME_NOT_FOUND;
                if (path.Payload) entry = core.UseFiles(files => files.TrashStat(area.Name, item.Id, path.Relative), token);
            }
            attributes = RecycleInfo(new(path, null, 0, item, entry)).FileAttributes;
            if (descriptor is not null) descriptor = RecycleSecurity(path);
            return STATUS_SUCCESS;
        }

        int OpenRecycle(RecyclePath path, bool create, uint options, uint access, out object fileNode, out FileInfo fileInfo)
        {
            fileNode = null!;
            fileInfo = default;
            if (area.Id == StorageMetadata.SystemArea || path.Invalid) return STATUS_OBJECT_NAME_NOT_FOUND;
            var actor = OperationOwner();
            if (path.Owner is not null && actor != path.Owner) return STATUS_ACCESS_DENIED;
            StorageTrashItem? item = null;
            StorageFileInfo? entry = null;
            StorageMountedFile? file = null;
            if (path.Info || path.Payload)
            {
                item = FindRecycle(path, duringCreate: create);
                if (create && path.Info) MarkShellInfo(path, created: true);
                else if (item is null) return STATUS_OBJECT_NAME_NOT_FOUND;
                if (path.Payload)
                {
                    if (create) return STATUS_OBJECT_NAME_COLLISION;
                    entry = core.UseFiles(files => files.TrashStat(area.Name, item!.Id, path.Relative), token);
                    if (!entry.Entry.Directory)
                        file = core.UseFiles(files => new StorageMountedFile(core, network, area.Name,
                            files.OpenTrash(area.Name, item!.Id, path.Relative), token), token);
                }
            }
            var handle = new RecycleHandle(path, actor, access, item, entry, file);
            fileInfo = RecycleInfo(handle);
            const uint nonDirectoryFile = 0x40;
            var directory = (fileInfo.FileAttributes & (uint)FileAttributes.Directory) != 0;
            if (directory && (options & nonDirectoryFile) != 0 || !directory && (options & FILE_DIRECTORY_FILE) != 0)
            {
                file?.Dispose();
                return directory ? STATUS_FILE_IS_A_DIRECTORY : STATUS_NOT_A_DIRECTORY;
            }
            fileNode = handle;
            return STATUS_SUCCESS;
        }

        int ReadRecycle(RecycleHandle handle, IntPtr buffer, ulong offset, uint length, out uint transferred)
        {
            transferred = 0;
            if (handle.File is { } file)
            {
                if (offset >= (ulong)file.Info.Size) return STATUS_END_OF_FILE;
                transferred = (uint)file.Read(buffer, (long)offset, (int)Math.Min(length, 1024U * 1024));
                return STATUS_SUCCESS;
            }
            var item = handle.Item ?? (handle.Path.Info ? FindRecycle(handle.Path) : null);
            var data = handle.Path.Ini ? DesktopIniContent : item is not null ? IndexContents(item) : Array.Empty<byte>();
            if (offset >= (ulong)data.Length) return STATUS_END_OF_FILE;
            transferred = (uint)Math.Min(length, (ulong)data.Length - offset);
            Marshal.Copy(data, (int)offset, buffer, (int)transferred);
            return STATUS_SUCCESS;
        }

        int WriteRecycle(RecycleHandle handle, ulong offset, uint length, bool append, bool constrained, out uint transferred, out FileInfo info)
        {
            transferred = 0;
            info = default;
            if (!handle.Path.Info && !handle.Path.Ini) return STATUS_ACCESS_DENIED;
            if (append) offset = (ulong)handle.ShellLength;
            if (offset > MaxShellFileSize || length > MaxShellFileSize - offset) return STATUS_INVALID_PARAMETER;
            if (constrained) length = (uint)Math.Min(length, Math.Max(0, handle.ShellLength - (int)offset));
            handle.ShellLength = Math.Max(handle.ShellLength, (int)(offset + length));
            transferred = length;
            info = RecycleInfo(handle);
            return STATUS_SUCCESS;
        }

        int ResizeRecycle(RecycleHandle handle, ulong size, bool allocation, out FileInfo info)
        {
            info = default;
            if (!handle.Path.Info && !handle.Path.Ini) return STATUS_ACCESS_DENIED;
            if (size > MaxShellFileSize) return STATUS_INVALID_PARAMETER;
            if (!allocation || size < (ulong)handle.ShellLength) handle.ShellLength = (int)size;
            info = RecycleInfo(handle);
            return STATUS_SUCCESS;
        }

        int MoveToRecycle(OpenFile item, string source, RecyclePath path)
        {
            if (path.Invalid || !path.Payload || path.Relative.Length != 0 || path.Owner is null || item.Owner != path.Owner ||
                (OperationOwner() is { } actor && actor != path.Owner)) return STATUS_ACCESS_DENIED;
            if (FindRecycle(path) is not null) return STATUS_OBJECT_NAME_COLLISION;
            item.File?.Flush();
            MarkShellInfo(path, created: false);
            core.UseFiles(files => files.MoveToTrash(area.Name, Portable(source), true, item.Entry.Entry.Directory,
                item.Entry.Entry.Id, path.Owner, path.Name), token);
            return STATUS_SUCCESS;
        }

        int RestoreRecycle(RecycleHandle handle, string destination)
        {
            var path = handle.Path;
            if (!path.Payload || path.Relative.Length != 0 || handle.Item is not { } item ||
                TryRecyclePath(destination, out _) || (OperationOwner() is { } actor && actor != path.Owner)) return STATUS_ACCESS_DENIED;
            core.UseFiles(files => files.RestoreTrash(area.Name, item.Id, Portable(destination)), token);
            handle.Restored = true;
            lock (shellGate) shellMetadata.Remove(path.Key);
            return STATUS_SUCCESS;
        }

        void DeleteRecycle(RecycleHandle handle)
        {
            var path = handle.Path;
            // The whole saved tree is removed in one kernel transaction when the $R root is deleted.
            // The shell may delete $I or descend into the tree before it deletes that root.
            if (!path.Payload || path.Relative.Length != 0 || handle.Restored || handle.Item is not { } item) return;
            try { core.UseFiles(files => { files.PurgeTrash(area.Name, item.Id); return true; }, token); }
            catch (FileNotFoundException) { }
            lock (shellGate) shellMetadata.Remove(path.Key);
        }

        IEnumerable<(string Name, FileInfo Info)> ListDirectory(OpenFile folder)
        {
            var children = core.UseFiles(files => files.List(folder.Entry.Entry.Id), token);
            foreach (var child in children) yield return (child.Entry.Name, Info(child));
            if (folder.Entry.Entry.Parent is null && area.Id != StorageMetadata.SystemArea &&
                !children.Any(child => WindowsNames.Equals(child.Entry.Name, RecycleRoot))) yield return (RecycleRoot, ShellInfo(directory: true));
        }

        IEnumerable<(string Name, FileInfo Info)> ListRecycle(RecycleHandle handle)
        {
            if (handle.Path.Payload && handle.Entry?.Entry.Directory == true)
            {
                var children = core.UseFiles(files => files.TrashChildren(area.Name, handle.Item!.Id, handle.Path.Relative), token);
                foreach (var child in children) yield return (child.Entry.Name, Info(child));
            }
            if (handle.Path.Name is not null) yield break;
            yield return (DesktopIni, ShellInfo(directory: false, DesktopIniContent.Length));
            if (handle.Path.Owner is not { } owner)
            {
                if (handle.Owner is { } actor) yield return (actor, ShellInfo(directory: true));
                yield break;
            }
            foreach (var item in ListOwnedTrash(owner))
            {
                var entry = core.UseFiles(files => files.TrashStat(area.Name, item.Id), token);
                yield return (item.WindowsName!, Info(entry));
                var info = new RecyclePath(owner, "$I" + item.WindowsName![2..]);
                if (ShellInfoVisible(info)) yield return (info.Name!, ShellInfo(false, IndexContents(item).Length, item.DeletedAt));
            }
        }
    }
}
#endif
