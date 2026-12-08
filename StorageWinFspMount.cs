#if PNT_WINFSP
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Fsp;
using Fsp.Interop;
using Microsoft.Win32;
using FileInfo = Fsp.Interop.FileInfo;

namespace Pnt;

[SupportedOSPlatform("windows")]
internal sealed class StorageWinFspMount : IDisposable
{
    readonly CancellationTokenSource stop = new();
    readonly FileSystemHost host;
    internal string Path { get; }

    internal StorageWinFspMount(StorageControl core, StorageNetwork network, StorageArea area)
    {
        host = new FileSystemHost(new FileSystem(core, network, area, stop.Token))
        {
            FileSystemName = "PNT Storage",
            SectorSize = 512,
            SectorsPerAllocationUnit = 8,
            MaxComponentLength = 255,
            CasePreservedNames = true,
            UnicodeOnDisk = true,
            PersistentAcls = true
        };
        try
        {
            var result = host.Mount(null);
            if (result < 0) throw new IOException($"WinFsp вернул 0x{result:X8}.");
            Path = host.MountPoint() ?? throw new IOException("WinFsp не назначил букву диска.");
        }
        catch { Dispose(); throw; }
    }

    public void Dispose()
    {
        stop.Cancel();
        try { host.Dispose(); }
        finally { stop.Dispose(); }
    }

    sealed class FileSystem(StorageControl core, StorageNetwork network, StorageArea area, CancellationToken token) : FileSystemBase
    {
        sealed record OpenFile(string Path, FileInfo Info, StorageRead? Read);
        static readonly byte[] descriptor = Security();

        static byte[] Security()
        {
            const FileSystemRights rights = FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize;
            var access = $"0x{(int)rights:X}";
            var sddl = $"O:SYG:BAD:P(A;;{access};;;SY)(A;;{access};;;BA)";
            try
            {
                var group = new NTAccount(Environment.MachineName, "PNTAdmin").Translate(typeof(SecurityIdentifier));
                sddl += $"(A;;{access};;;{group.Value})";
            }
            catch (IdentityNotMappedException) { }
            var value = new RawSecurityDescriptor(sddl);
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var settings = machine.OpenSubKey(@"SOFTWARE\PNT\Storage");
            if (settings?.GetValue("Readers") is string[] readers)
                foreach (var reader in readers.Distinct(StringComparer.Ordinal))
                {
                    SecurityIdentifier sid;
                    try { sid = new SecurityIdentifier(reader); }
                    catch (ArgumentException) { continue; }
                    value.DiscretionaryAcl!.InsertAce(value.DiscretionaryAcl.Count,
                        new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, (int)rights, sid, false, null));
                }
            var buffer = new byte[value.BinaryLength];
            value.GetBinaryForm(buffer, 0);
            return buffer;
        }

        static string Portable(string file) => file.Replace('\\', '/');

        public override int ExceptionHandler(Exception error) => error switch
        {
            FileNotFoundException or DirectoryNotFoundException => STATUS_OBJECT_NAME_NOT_FOUND,
            UnauthorizedAccessException => STATUS_ACCESS_DENIED,
            ArgumentException => STATUS_INVALID_PARAMETER,
            _ => STATUS_UNEXPECTED_IO_ERROR
        };

        static FileInfo Info(StorageFileInfo value, StorageVersion? version = null)
        {
            version ??= value.Heads.FirstOrDefault();
            var time = version is { Created: >= 0 and <= 253402300799999 }
                ? DateTimeOffset.FromUnixTimeMilliseconds(version.Created).ToFileTime() : 0;
            var size = (ulong)(version?.Size ?? 0);
            return new FileInfo
            {
                FileAttributes = (uint)(value.Entry.Directory ? FileAttributes.Directory : FileAttributes.ReadOnly),
                AllocationSize = size,
                FileSize = size,
                CreationTime = (ulong)time,
                LastAccessTime = (ulong)time,
                LastWriteTime = (ulong)time,
                ChangeTime = (ulong)time
            };
        }

        public override int GetVolumeInfo(out VolumeInfo volumeInfo)
        {
            var status = core.VolumeStatus(token);
            volumeInfo = new VolumeInfo { TotalSize = (ulong)status.Capacity, FreeSize = (ulong)status.Free };
            volumeInfo.SetVolumeLabel("PNT " + area.Name[..Math.Min(27, area.Name.Length)]);
            return STATUS_SUCCESS;
        }

        public override int GetSecurityByName(string fileName, out uint attributes, ref byte[] securityDescriptor)
        {
            var info = core.UseFiles(files => files.Stat(area.Name, Portable(fileName)), token);
            attributes = Info(info).FileAttributes;
            if (securityDescriptor is not null) securityDescriptor = descriptor;
            return STATUS_SUCCESS;
        }

        public override int GetSecurity(object fileNode, object fileDesc, ref byte[] securityDescriptor)
        {
            securityDescriptor = descriptor;
            return STATUS_SUCCESS;
        }

        public override int Open(string fileName, uint createOptions, uint grantedAccess, out object fileNode, out object fileDesc,
            out FileInfo fileInfo, out string normalizedName)
        {
            fileNode = fileDesc = null!;
            fileInfo = default;
            normalizedName = null!;
            if ((grantedAccess & 0x000d0116) != 0) return STATUS_ACCESS_DENIED;
            var path = Portable(fileName);
            var handle = core.UseFiles(files =>
            {
                var value = files.Stat(area.Name, path);
                var read = value.Entry.Directory ? null : files.Open(area.Name, path);
                return new OpenFile(path, Info(value, read?.Version), read);
            }, token);
            fileNode = handle;
            fileInfo = handle.Info;
            return STATUS_SUCCESS;
        }

        public override int GetFileInfo(object fileNode, object fileDesc, out FileInfo fileInfo)
        {
            fileInfo = ((OpenFile)fileNode).Info;
            return STATUS_SUCCESS;
        }

        public override int Read(object fileNode, object fileDesc, IntPtr buffer, ulong offset, uint length, out uint transferred)
        {
            transferred = 0;
            if (((OpenFile)fileNode).Read is not { } read) return STATUS_INVALID_PARAMETER;
            if (offset >= (ulong)read.Version.Size) return STATUS_END_OF_FILE;
            transferred = (uint)core.ReadMounted(read, (long)offset, (int)Math.Min(length, 1024U * 1024), buffer, network, token)
                .GetAwaiter().GetResult();
            return STATUS_SUCCESS;
        }

        public override bool ReadDirectoryEntry(object fileNode, object fileDesc, string pattern, string marker, ref object context,
            out string fileName, out FileInfo fileInfo)
        {
            var folder = (OpenFile)fileNode;
            if (context is not IEnumerator<StorageFileInfo> entries)
            {
                var children = core.UseFiles(files => files.List(area.Name, folder.Path), token)
                    .OrderBy(value => value.Entry.Name, StringComparer.OrdinalIgnoreCase);
                entries = (marker is null ? children : children.Where(value =>
                    StringComparer.OrdinalIgnoreCase.Compare(value.Entry.Name, marker) > 0)).GetEnumerator();
                context = entries;
            }
            if (entries.MoveNext())
            {
                fileName = entries.Current.Entry.Name;
                fileInfo = Info(entries.Current);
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
