#if PNT_WINFSP
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using Fsp;
using Fsp.Interop;
using FileInfo = Fsp.Interop.FileInfo;
using Pnt.Cli;

namespace Pnt.Storage;

[SupportedOSPlatform("windows")]
internal sealed partial class StorageWinFspMount : IDisposable
{
    readonly CancellationTokenSource stop = new();
    readonly FileSystemHost host;
    internal string Path { get; }

    internal StorageWinFspMount(StorageControl core, StorageNetwork network, StorageArea area)
    {
        var fileSystem = new FileSystem(core, network, area, stop.Token);
        host = new FileSystemHost(fileSystem)
        {
            FileSystemName = "PNT Storage",
            VolumeSerialNumber = BinaryPrimitives.ReadUInt32LittleEndian(area.Id.ToByteArray()),
            VolumeCreationTime = (ulong)DateTimeOffset.FromUnixTimeMilliseconds(core.Created).ToFileTime(),
            SectorSize = 512,
            SectorsPerAllocationUnit = 8,
            MaxComponentLength = 255,
            CasePreservedNames = true,
            UnicodeOnDisk = true,
            PersistentAcls = true,
            ReparsePoints = false,
            DeviceControl = true
        };
        try
        {
            // The shell only includes volumes registered with the Windows Mount Manager in its Recycle Bin.
            var result = area.Id == StorageMetadata.SystemArea ? -1 : MountWithManager(host);
            if (result < 0) result = host.Mount(null);
            if (result < 0) throw new IOException($"WinFsp вернул 0x{result:X8}.");
            Path = host.MountPoint() ?? throw new IOException("WinFsp не назначил букву диска.");
            if (Path.StartsWith(@"\\.\", StringComparison.Ordinal)) Path = Path[4..];
            fileSystem.RecycleVolume = Path.TrimEnd('\\') + "\\";
        }
        catch { Dispose(); throw; }
    }

    static int MountWithManager(FileSystemHost host)
    {
        var taken = DriveInfo.GetDrives().Select(drive => char.ToUpperInvariant(drive.Name[0])).ToHashSet();
        for (var letter = 'Z'; letter >= 'D'; letter--)
        {
            if (taken.Contains(letter)) continue;
            var result = host.Mount(@"\\.\" + letter + ":");
            // A concurrent mount may claim the chosen letter. Only retry with a lower letter in that case.
            if (result != unchecked((int)0xC0000035)) return result; // STATUS_OBJECT_NAME_COLLISION
        }
        return -1;
    }

    public void Dispose()
    {
        try { host.Dispose(); }
        finally { stop.Cancel(); stop.Dispose(); }
    }

    sealed partial class FileSystem(StorageControl core, StorageNetwork network, StorageArea area, CancellationToken token) : FileSystemBase
    {
        const uint WriteThrough = 0x2;
        sealed class OpenFile(StorageFileInfo entry, StorageMountedFile? file, bool synchronous, uint access, string? owner)
        {
            internal volatile StorageFileInfo Entry = entry;
            internal StorageMountedFile? File { get; } = file;
            internal bool Synchronous { get; } = synchronous;
            internal uint Access { get; } = access;
            internal string? Owner { get; } = owner;
        }
        static readonly byte[] readOnly = Security(FileSystemRights.ReadAndExecute);
        static readonly byte[] readWrite = Security(FileSystemRights.Modify);
        static readonly byte[] localRead = Security(FileSystemRights.Read, "SY", "BA");
        readonly ConcurrentDictionary<OpenFile, byte> writableFiles = new();
        bool ReadOnly => area.Id == StorageMetadata.SystemArea || core.AuditReadOnly;
        // Keep namespace ACLs independent of the temporary mode so cached ACLs do not extend it.
        byte[] Descriptor(StorageFileInfo entry) => StorageSystemLocalFiles.IsRestricted(entry) ? localRead :
            area.Id == StorageMetadata.SystemArea ? readOnly : readWrite;

        static byte[] Security(FileSystemRights rights, params string[] trustees)
        {
            var access = $"0x{(int)(rights | FileSystemRights.Synchronize):X}";
            var entries = string.Concat((trustees.Length == 0 ? ["WD"] : trustees).Select(trustee => $"(A;;{access};;;{trustee})"));
            var value = new RawSecurityDescriptor("O:SYG:BAD:P" + entries);
            var buffer = new byte[value.BinaryLength];
            value.GetBinaryForm(buffer, 0);
            return buffer;
        }

        static string Portable(string file) => file.Replace('\\', '/');

        public override int ExceptionHandler(Exception error)
        {
            var status = error switch
            {
                FileNotFoundException => STATUS_OBJECT_NAME_NOT_FOUND,
                DirectoryNotFoundException => STATUS_OBJECT_PATH_NOT_FOUND,
                UnauthorizedAccessException => STATUS_ACCESS_DENIED,
                StoragePathOccupiedException => STATUS_OBJECT_NAME_COLLISION,
                StorageDirectoryNotEmptyException => STATUS_DIRECTORY_NOT_EMPTY,
                StorageWriteConflictException => STATUS_SHARING_VIOLATION,
                StorageCapacityException => STATUS_DISK_FULL,
                StorageAuditReadOnlyException => STATUS_MEDIA_WRITE_PROTECTED,
                OperationCanceledException when token.IsCancellationRequested => STATUS_CANCELLED,
                ArgumentException or OverflowException => STATUS_INVALID_PARAMETER,
                _ => STATUS_UNEXPECTED_IO_ERROR
            };
            if (status == STATUS_UNEXPECTED_IO_ERROR)
                Console.Error.WriteLine($"pnt: Storage WinFsp ({area.Name}): {error.GetType().Name} (0x{error.HResult:X8}): {error.Message}");
            return status;
        }

        static ulong Time(long value) => value is >= 0 and <= 253402300799999
            ? (ulong)DateTimeOffset.FromUnixTimeMilliseconds(value).ToFileTime() : 0;

        static long? FileTimeChange(ulong value) => value is 0 or ulong.MaxValue or (ulong.MaxValue - 1)
            ? null : checked((long)value);

        FileInfo Info(StorageFileInfo value, StorageMountedFile? file = null)
        {
            var opened = file?.Info;
            var version = opened?.Version ?? value.Heads.FirstOrDefault();
            var size = (ulong)(opened?.Size ?? version?.Size ?? 0);
            var modified = Time(version?.Created ?? value.Created);
            var basic = value.Entry.BasicInfo;
            var attributes = (FileAttributes)(basic?.Attributes ?? 0);
            if (StoragePath.IsHiddenName(value.Entry.Name)) attributes |= FileAttributes.Hidden;
            if (value.Entry.Directory) attributes |= FileAttributes.Directory;
            else if (ReadOnly) attributes |= FileAttributes.ReadOnly;
            return new FileInfo
            {
                FileAttributes = (uint)(attributes == 0 ? FileAttributes.Normal : attributes),
                AllocationSize = (size + 4095) & ~4095UL,
                FileSize = size,
                CreationTime = basic?.CreationTime is { } created ? (ulong)created : Time(value.Created),
                LastAccessTime = basic?.LastAccessTime is { } accessed ? (ulong)accessed : modified,
                LastWriteTime = basic?.LastWriteTime is { } written ? (ulong)written : modified,
                ChangeTime = basic?.ChangeTime is { } changed ? (ulong)changed : modified
            };
        }

        FileInfo Info(OpenFile item, bool refresh = false)
        {
            if (refresh && area.Id != StorageMetadata.SystemArea)
            {
                try { item.Entry = core.UseFiles(files => files.Stat(area.Name, item.Entry.Entry.Id), token); }
                catch (FileNotFoundException) { }
            }
            return Info(item.Entry, item.File);
        }

        public override int GetVolumeInfo(out VolumeInfo volumeInfo)
        {
            var (total, free) = core.MountedSpace(area.Name, token);
            volumeInfo = new VolumeInfo { TotalSize = (ulong)total, FreeSize = (ulong)free };
            volumeInfo.SetVolumeLabel("PNT " + area.Name[..Math.Min(27, area.Name.Length)]);
            return STATUS_SUCCESS;
        }

        public override int GetSecurityByName(string fileName, out uint attributes, ref byte[] securityDescriptor)
        {
            if (TryVirtualRecyclePath(fileName, out var path))
                return GetRecycleSecurityByName(path, out attributes, ref securityDescriptor);
            var info = core.UseFiles(files => files.Stat(area.Name, Portable(fileName), token: token), token);
            attributes = Info(info).FileAttributes;
            if (securityDescriptor is not null) securityDescriptor = Descriptor(info);
            return STATUS_SUCCESS;
        }

        public override int GetSecurity(object fileNode, object fileDesc, ref byte[] securityDescriptor)
        {
            securityDescriptor = fileNode is RecycleHandle recycled ? RecycleSecurity(recycled.Path) : Descriptor(((OpenFile)fileNode).Entry);
            return STATUS_SUCCESS;
        }

        public override int SetSecurity(object fileNode, object fileDesc, AccessControlSections sections, byte[] descriptor)
        {
            if (fileNode is not RecycleHandle) return STATUS_NOT_SUPPORTED;
            return ReadOnly ? STATUS_MEDIA_WRITE_PROTECTED : STATUS_SUCCESS;
        }

        public override int Open(string fileName, uint createOptions, uint grantedAccess, out object fileNode, out object fileDesc,
            out FileInfo fileInfo, out string normalizedName)
        {
            fileNode = fileDesc = null!;
            fileInfo = default;
            normalizedName = null!;
            const FileSystemRights changes = FileSystemRights.Write | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles;
            if (ReadOnly && (grantedAccess & (uint)changes) != 0) return STATUS_MEDIA_WRITE_PROTECTED;
            if (TryVirtualRecyclePath(fileName, out var recyclePath))
                return OpenRecycle(recyclePath, create: false, createOptions, grantedAccess, out fileNode, out fileInfo);
            var path = Portable(fileName);
            var owner = area.Id == StorageMetadata.SystemArea ? null : OperationOwner();
            var handle = core.UseFiles(files =>
            {
                var value = files.Stat(area.Name, path, token: token);
                var file = value.Entry.Directory ? null : new StorageMountedFile(core, network, area.Name, files.Open(area.Name, path, token: token), token);
                return new OpenFile(value, file, (createOptions & WriteThrough) != 0, grantedAccess, owner);
            }, token);
            if (handle.File is not null && (grantedAccess & (uint)(FileSystemRights.WriteData | FileSystemRights.AppendData)) != 0)
                writableFiles.TryAdd(handle, 0);
            fileNode = handle;
            fileInfo = Info(handle.Entry, handle.File);
            return STATUS_SUCCESS;
        }

        public override int Create(string fileName, uint createOptions, uint grantedAccess, uint attributes, byte[] securityDescriptor,
            ulong allocationSize, out object fileNode, out object fileDesc, out FileInfo fileInfo, out string normalizedName)
        {
            fileNode = fileDesc = null!;
            fileInfo = default;
            normalizedName = null!;
            if (ReadOnly) return STATUS_MEDIA_WRITE_PROTECTED;
            if (TryVirtualRecyclePath(fileName, out var recyclePath))
                return OpenRecycle(recyclePath, create: true, createOptions, grantedAccess, out fileNode, out fileInfo);
            var path = Portable(fileName);
            var id = (createOptions & FILE_DIRECTORY_FILE) != 0
                ? core.UseFiles(files => files.Mkdir(area.Name, path), token).Id
                : core.UseFilesAsync(files => files.Write(area.Name, path, Stream.Null, null, token, network, createOnly: true), token)
                    .GetAwaiter().GetResult().File;
            var basicAttributes = attributes & StorageBasicInfo.AttributeMask;
            if (basicAttributes != 0)
                core.UseFiles(files => files.SetBasicInfo(area.Name, id, new(basicAttributes, null, null, null, null)), token);
            return Open(fileName, createOptions, grantedAccess, out fileNode, out fileDesc, out fileInfo, out normalizedName);
        }

        public override int GetFileInfo(object fileNode, object fileDesc, out FileInfo fileInfo)
        {
            if (fileNode is RecycleHandle recycled)
            {
                fileInfo = RecycleInfo(recycled);
                return STATUS_SUCCESS;
            }
            var item = (OpenFile)fileNode;
            fileInfo = Info(item, refresh: true);
            return STATUS_SUCCESS;
        }

        public override int SetBasicInfo(object fileNode, object fileDesc, uint attributes, ulong creationTime, ulong lastAccessTime,
            ulong lastWriteTime, ulong changeTime, out FileInfo fileInfo)
        {
            fileInfo = default;
            if (ReadOnly) return STATUS_MEDIA_WRITE_PROTECTED;
            if (fileNode is RecycleHandle recycled)
            {
                fileInfo = RecycleInfo(recycled);
                return STATUS_SUCCESS;
            }
            var item = (OpenFile)fileNode;
            if (attributes != uint.MaxValue && (attributes & ~StorageBasicInfo.AcceptedAttributes) != 0) return STATUS_NOT_SUPPORTED;
            var change = new StorageBasicInfo(attributes == uint.MaxValue ? null : attributes,
                FileTimeChange(creationTime), FileTimeChange(lastAccessTime), FileTimeChange(lastWriteTime), FileTimeChange(changeTime));
            // Explorer can set the source timestamp before closing the destination handle.
            if (change.LastWriteTime is not null || change.ChangeTime is not null) item.File?.Flush();
            item.Entry = core.UseFiles(files => files.SetBasicInfo(area.Name, item.Entry.Entry.Id, change), token);
            fileInfo = Info(item);
            return STATUS_SUCCESS;
        }

        public override int Control(object fileNode, object fileDesc, uint code, IntPtr input, uint inputLength,
            IntPtr output, uint outputLength, out uint transferred)
        {
            transferred = 0;
            if (code is not (WindowsStorageProperties.QueryCode or WindowsStorageProperties.RestoreCode or WindowsStorageProperties.PriorityCode))
                return STATUS_INVALID_DEVICE_REQUEST;
            if (fileNode is not OpenFile item || inputLength is < 2 or > 256 || inputLength % 2 != 0)
                return STATUS_INVALID_PARAMETER;
            var write = code != WindowsStorageProperties.QueryCode;
            var required = code switch
            {
                WindowsStorageProperties.RestoreCode => FileSystemRights.WriteData,
                WindowsStorageProperties.PriorityCode => FileSystemRights.WriteAttributes,
                _ => FileSystemRights.ReadData
            };
            if ((item.Access & (uint)required) == 0 || write && ReadOnly) return STATUS_ACCESS_DENIED;
            if (write && outputLength < WindowsStorageProperties.BufferSize) return STATUS_BUFFER_TOO_SMALL;
            var command = Marshal.PtrToStringUni(input, (int)inputLength / sizeof(char))!;
            if (item.Entry.Entry.Directory && (code == WindowsStorageProperties.RestoreCode || !write && command is not ("info" or "priority")))
                return STATUS_INVALID_PARAMETER;
            var payload = code == WindowsStorageProperties.PriorityCode
                ? WindowsStorageProperties.WritePriority(core, area, item.Entry, command, token)
                : WindowsStorageProperties.Execute(core, network, area, item.Entry, command, write, token);
            var chars = payload.ToCharArray();
            var bytes = (uint)(chars.Length * sizeof(char));
            if (bytes > outputLength) return STATUS_BUFFER_TOO_SMALL;
            Marshal.Copy(chars, 0, output, chars.Length);
            transferred = bytes;
            return STATUS_SUCCESS;
        }

        public override int Read(object fileNode, object fileDesc, IntPtr buffer, ulong offset, uint length, out uint transferred)
        {
            transferred = 0;
            if (fileNode is RecycleHandle recycled) return ReadRecycle(recycled, buffer, offset, length, out transferred);
            if (((OpenFile)fileNode).File is not { } file) return STATUS_INVALID_PARAMETER;
            if (offset >= (ulong)file.Info.Size) return STATUS_END_OF_FILE;
            transferred = (uint)file.Read(buffer, checked((long)offset), (int)Math.Min(length, 1024U * 1024));
            return STATUS_SUCCESS;
        }

        public override int Write(object fileNode, object fileDesc, IntPtr buffer, ulong offset, uint length, bool append,
            bool constrainedIo, out uint transferred, out FileInfo fileInfo)
        {
            transferred = 0;
            fileInfo = default;
            if (ReadOnly) return STATUS_MEDIA_WRITE_PROTECTED;
            if (fileNode is RecycleHandle recycled)
                return WriteRecycle(recycled, offset, length, append, constrainedIo, out transferred, out fileInfo);
            var item = (OpenFile)fileNode;
            if (item.File is not { } file) return STATUS_INVALID_PARAMETER;
            var position = append ? file.Info.Size : checked((long)offset);
            while (transferred < length)
            {
                var count = (int)Math.Min(1024U * 1024, length - transferred);
                var written = file.Write(IntPtr.Add(buffer, checked((int)transferred)), position + transferred, count, constrained: constrainedIo);
                transferred += (uint)written;
                if (written < count) break;
            }
            if (item.Synchronous) file.Flush();
            fileInfo = Info(item, refresh: item.Synchronous);
            return STATUS_SUCCESS;
        }

        public override int Flush(object fileNode, object fileDesc, out FileInfo fileInfo)
        {
            fileInfo = default;
            if (fileNode is OpenFile item)
            {
                item.File?.Flush();
                fileInfo = Info(item, refresh: true);
            }
            else if (fileNode is RecycleHandle recycled) fileInfo = RecycleInfo(recycled);
            else foreach (var file in writableFiles.Keys) file.File!.Flush();
            return STATUS_SUCCESS;
        }

        public override int Overwrite(object fileNode, object fileDesc, uint attributes, bool replaceAttributes,
            ulong allocationSize, out FileInfo fileInfo) => SetFileSize(fileNode, fileDesc, 0, false, out fileInfo);

        public override int SetFileSize(object fileNode, object fileDesc, ulong size, bool allocationSize, out FileInfo fileInfo)
        {
            fileInfo = default;
            if (ReadOnly) return STATUS_MEDIA_WRITE_PROTECTED;
            if (fileNode is RecycleHandle recycled)
                return ResizeRecycle(recycled, size, allocationSize, out fileInfo);
            var item = (OpenFile)fileNode;
            if (item.File is not { } file) return STATUS_INVALID_PARAMETER;
            if (!allocationSize || size < (ulong)file.Info.Size) file.Resize(checked((long)size));
            fileInfo = Info(item);
            return STATUS_SUCCESS;
        }

        public override int CanDelete(object fileNode, object fileDesc, string fileName)
        {
            if (ReadOnly) return STATUS_MEDIA_WRITE_PROTECTED;
            if (fileNode is RecycleHandle recycled)
                return recycled.Path.Name is null ? STATUS_ACCESS_DENIED : STATUS_SUCCESS;
            var item = (OpenFile)fileNode;
            if (item.Entry.Entry.Parent is null) return STATUS_ACCESS_DENIED;
            if (item.Entry.Entry.Directory && core.UseFiles(files => files.List(item.Entry.Entry.Id).Length, token) != 0)
                return STATUS_DIRECTORY_NOT_EMPTY;
            return STATUS_SUCCESS;
        }

        public override int Rename(object fileNode, object fileDesc, string fileName, string newFileName, bool replaceIfExists)
        {
            if (ReadOnly) return STATUS_MEDIA_WRITE_PROTECTED;
            if (fileNode is RecycleHandle recycled) return RestoreRecycle(recycled, newFileName);
            var item = (OpenFile)fileNode;
            if (TryVirtualRecyclePath(newFileName, out var destination)) return MoveToRecycle(item, fileName, destination);
            item.File?.Flush();
            core.UseFiles(files => files.Move(area.Name, Portable(fileName), Portable(newFileName), replaceIfExists, item.Entry.Entry.Id), token);
            return STATUS_SUCCESS;
        }

        public override void Cleanup(object fileNode, object fileDesc, string fileName, uint flags)
        {
            if (fileNode is RecycleHandle recycled)
            {
                if ((flags & CleanupDelete) != 0) DeleteRecycle(recycled);
                return;
            }
            var item = (OpenFile)fileNode;
            if ((flags & CleanupDelete) != 0)
                core.UseFiles(files => { files.Remove(area.Name, Portable(fileName), false, file: item.Entry.Entry.Id, permanent: true); return true; }, token);
            else item.File?.Flush();
        }

        public override void Close(object fileNode, object fileDesc)
        {
            if (fileNode is RecycleHandle recycled)
            {
                recycled.File?.Dispose();
                return;
            }
            var item = (OpenFile)fileNode;
            writableFiles.TryRemove(item, out _);
            using var file = item.File;
            try { file?.Flush(); }
            catch (Exception error) { Console.Error.WriteLine("pnt: Storage: " + error.Message); }
        }

        public override bool ReadDirectoryEntry(object fileNode, object fileDesc, string pattern, string marker, ref object context,
            out string fileName, out FileInfo fileInfo)
        {
            if (context is not IEnumerator<(string Name, FileInfo Info)> entries)
            {
                var children = fileNode is RecycleHandle recycled ? ListRecycle(recycled) : ListDirectory((OpenFile)fileNode);
                children = children.OrderBy(value => value.Name, StringComparer.OrdinalIgnoreCase);
                entries = (marker is null ? children : children.Where(value =>
                    StringComparer.OrdinalIgnoreCase.Compare(value.Name, marker) > 0)).GetEnumerator();
                context = entries;
            }
            if (entries.MoveNext())
            {
                (fileName, fileInfo) = entries.Current;
                return true;
            }
            entries.Dispose();
            fileName = null!;
            fileInfo = default;
            return false;
        }
    }
}
#endif
