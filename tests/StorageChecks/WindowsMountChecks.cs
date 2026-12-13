using System.Buffers.Binary;
using System.Runtime.Versioning;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Pnt;

[SupportedOSPlatform("windows")]
static class WindowsMountChecks
{
    [STAThread]
    public static void Main(string[] args)
    {
        using var user = WindowsIdentity.GetCurrent();
        var shellCheck = args is ["--shell"];
        if (!shellCheck && new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator))
            throw new Exception("Run the WinFsp test from a normal Windows session.");
        var sandbox = Directory.CreateTempSubdirectory("pnt-winfsp-check-");
        try
        {
            using var cert = Certificate.Load(Path.Combine(sandbox.FullName, "node.pfx"));
            using var metadata = new Store(Path.Combine(sandbox.FullName, "node.db"));
            var localFiles = PrepareLocalProjection(sandbox.FullName);
            var frozen = false;
            using var core = new StorageControl(sandbox.FullName, Certificate.Id(cert), cert, installationDirectory: sandbox.FullName,
                systemLocalFiles: localFiles, auditReadOnly: () => frozen);
            var network = new StorageNetwork(metadata, cert);
            core.Start(default);
            var areas = core.UseFiles(files => files.Areas(), default);
            var generalArea = areas.Single(area => area.Name == "general");
            using var general = new StorageWinFspMount(core, network, generalArea);
            if (shellCheck)
            {
                CheckRecycleBin(core, general.Path + "\\", user.User!.Value);
                return;
            }
            using var system = new StorageWinFspMount(core, network, areas.Single(area => area.Name == "system"));
            if (args is ["--explorer", var stop])
            {
                var sample = Path.Combine(general.Path + "\\", "PNT-Explorer-Check.txt");
                File.WriteAllText(sample, "first revision");
                File.WriteAllText(sample, "second revision");
                Console.WriteLine(sample);
                var deadline = Environment.TickCount64 + 300_000;
                while (!File.Exists(stop) && Environment.TickCount64 < deadline) Thread.Sleep(250);
                return;
            }
            var folder = Path.Combine(general.Path + "\\", "files");
            Directory.CreateDirectory(folder);
            var first = Path.Combine(folder, "first.txt");
            var second = Path.Combine(folder, "second.txt");
            File.WriteAllText(first, "write");
            File.AppendAllText(first, " append");
            File.WriteAllText(second, "replace");
            File.Move(first, second, overwrite: true);
            if (File.ReadAllText(second) != "write append") throw new Exception("WinFsp did not persist and replace a file.");
            CheckProperties(second);
            File.Copy(second, first);
            if (File.ReadAllText(first) != "write append") throw new Exception("Windows could not copy a file on WinFsp.");
            File.Delete(first);
            if (new DriveInfo(general.Path + "\\").TotalSize <= 0) throw new Exception("WinFsp did not report the Storage pool size.");
            CheckBasicInformation(folder);
            CheckHiddenNames(folder);
            CheckLinks(general.Path + "\\", sandbox.FullName, folder, second);
            CheckPriorities(folder);
            CheckAuditMode(folder, freeze => core.ChangeAuditState(() => frozen = freeze));
            CheckRecycleProjection(core, network, generalArea, general.Path + "\\", user.User!.Value);
            var owner = Path.Combine(system.Path + "\\", ".pnt", "local", "node.json");
            if (!File.ReadAllText(owner).Contains(Certificate.Id(cert), StringComparison.Ordinal))
                throw new Exception("The owning node cannot read its physical passport through WinFsp.");
            CheckLocalProjectionAccess(system.Path + "\\");
            CheckWebAssetRead(core, system.Path + "\\");
            try
            {
                File.WriteAllText(Path.Combine(system.Path + "\\", "denied.txt"), "denied");
                throw new Exception("WinFsp accepted a user write to system.");
            }
            catch (Exception error) when (error is UnauthorizedAccessException or IOException) { }
            try
            {
                File.SetLastWriteTimeUtc(owner, new DateTime(2024, 2, 3, 4, 5, 6, DateTimeKind.Utc));
                throw new Exception("WinFsp accepted a metadata change to system.");
            }
            catch (Exception error) when (error is UnauthorizedAccessException or IOException) { }
            File.Delete(second);
            Directory.Delete(folder);
            if (Directory.Exists(folder)) throw new Exception("WinFsp did not delete the directory.");
            Console.WriteLine("PASS: native WinFsp writes, file and directory metadata, pool size, system protection and version inspection through file handles.");
        }
        finally { sandbox.Delete(recursive: true); }
    }

    static void CheckRecycleProjection(StorageControl core, StorageNetwork network, StorageArea general, string drive, string owner)
    {
        var name = $"PNT-recycle-{Guid.NewGuid():N}.txt";
        var original = Path.Combine(drive, name);
        var root = Path.Combine(drive, "$RECYCLE.BIN");
        var bucket = Path.Combine(root, owner);
        const string payloadName = "$R000001.txt";
        const string indexName = "$I000001.txt";
        const string expected = "PNT Recycle Bin contents";
        var payload = Path.Combine(bucket, payloadName);
        var index = Path.Combine(bucket, indexName);
        const FileAttributes nativeAttributes = FileAttributes.Hidden | FileAttributes.System | FileAttributes.Directory;
        if ((File.GetAttributes(root) & nativeAttributes) != nativeAttributes || (File.GetAttributes(bucket) & nativeAttributes) != nativeAttributes)
            throw new Exception("WinFsp did not expose the native Recycle Bin attributes.");

        File.WriteAllText(original, expected);
        File.Move(original, payload);
        using (var info = new FileStream(index, FileMode.CreateNew)) info.Write("index content generated by the shell"u8);
        if (File.Exists(original) || File.ReadAllText(payload) != expected ||
            !Encoding.Unicode.GetString(File.ReadAllBytes(index).AsSpan(28)).Equals(original + "\0", StringComparison.Ordinal) ||
            !Directory.GetFileSystemEntries(bucket).Contains(index, StringComparer.OrdinalIgnoreCase))
            throw new Exception("WinFsp did not project the native recycle pair from PNT Storage.");

        using (var openedAgain = new StorageWinFspMount(core, network, general))
        {
            var otherPath = openedAgain.Path + "\\";
            var reloaded = Path.Combine(otherPath, "$RECYCLE.BIN", owner, indexName);
            if (!Encoding.Unicode.GetString(File.ReadAllBytes(reloaded).AsSpan(28)).Equals(Path.Combine(otherPath, name) + "\0", StringComparison.Ordinal))
                throw new Exception("A new mount did not project the stored entry with its current drive letter.");
        }

        File.Delete(index);
        File.Move(payload, original);
        if (File.ReadAllText(original) != expected) throw new Exception("WinFsp did not restore the original content.");
        using (var info = new FileStream(index, FileMode.CreateNew)) info.Write("shell data before its rename"u8);
        File.Move(original, payload);
        File.Delete(payload);
        if (core.UseFiles(files => files.ListWindowsTrash("general", owner), default).Length != 0 || File.Exists(index))
            throw new Exception("WinFsp did not remove the recycle pair from PNT Storage.");
        var folder = Path.Combine(drive, "PNT-recycle-folder");
        var folderPayload = Path.Combine(bucket, "$R000002");
        Directory.CreateDirectory(Path.Combine(folder, "nested"));
        File.WriteAllText(Path.Combine(folder, "nested", "file.txt"), expected);
        Directory.Move(folder, folderPayload);
        if (File.ReadAllText(Path.Combine(folderPayload, "nested", "file.txt")) != expected)
            throw new Exception("WinFsp could not read a file inside a recycled directory.");
        Directory.Delete(folderPayload, recursive: true);
        if (core.UseFiles(files => files.ListWindowsTrash("general", owner), default).Length != 0)
            throw new Exception("WinFsp did not purge a recycled directory tree.");
        Console.WriteLine("PASS: native WinFsp recycle pairs, both creation orders, current mount letter, restore and recursive purge.");
    }

    static void CheckRecycleBin(StorageControl core, string drive, string owner)
    {
        var name = $"PNT-shell-{Guid.NewGuid():N}.txt";
        var path = Path.Combine(drive, name);
        const string saved = "round trip through the Windows Recycle Bin";
        var bucket = Path.Combine(drive, "$RECYCLE.BIN", owner);
        var volumeName = new StringBuilder(100);
        if (!GetVolumeNameForVolumeMountPoint(drive, volumeName, volumeName.Capacity))
            throw NativeError("The isolated WinFsp volume did not obtain a Mount Manager GUID");
        var shellType = Type.GetTypeFromProgID("Shell.Application") ?? throw new Exception("Windows Shell automation is missing.");
        dynamic shell = Activator.CreateInstance(shellType)!;
        var start = DateTimeOffset.UtcNow.AddSeconds(-2).ToFileTime();
        File.WriteAllText(path, saved);
        Recycle(path);
        var item = Deletion(name);
        var index = File.ReadAllBytes(Path.Combine(bucket, "$I" + item.WindowsName![2..]));
        if (item.WindowsOwner != owner || File.Exists(path) || File.ReadAllText(Path.Combine(bucket, item.WindowsName)) != saved ||
            BinaryPrimitives.ReadUInt64LittleEndian(index) != 2 || BinaryPrimitives.ReadInt64LittleEndian(index.AsSpan(8)) != Encoding.UTF8.GetByteCount(saved) ||
            BinaryPrimitives.ReadInt64LittleEndian(index.AsSpan(16)) < start ||
            BinaryPrimitives.ReadInt32LittleEndian(index.AsSpan(24)) != path.Length + 1 ||
            Encoding.Unicode.GetString(index.AsSpan(28)) != path + "\0")
            throw new Exception("WinFsp did not publish the original file and Windows recycle metadata.");
        dynamic items = shell.NameSpace(10).Items();
        object? matching = null;
        for (var i = 0; i < (int)items.Count; i++)
        {
            dynamic bounced = items.Item(i);
            if (string.Equals((string)bounced.Path, Path.Combine(bucket, item.WindowsName), StringComparison.OrdinalIgnoreCase))
            {
                matching = bounced;
                break;
            }
        }
        if (matching is null) throw new Exception("The Windows Recycle Bin did not enumerate the PNT item.");
        ((dynamic)matching).InvokeVerb("undelete");
        if (!SpinWait.SpinUntil(() => File.Exists(path), TimeSpan.FromSeconds(3)) || File.ReadAllText(path) != saved ||
            core.UseFiles(files => files.ListTrash("general"), default).Any(value => value.Id == item.Id))
            throw new Exception("The Windows Recycle Bin did not restore the PNT item.");

        var otherOwner = owner[..(owner.LastIndexOf('-') + 1)] + "42424242";
        try
        {
            _ = Directory.GetFileSystemEntries(Path.Combine(drive, "$RECYCLE.BIN", otherOwner));
            throw new Exception("WinFsp exposed another Windows account's Recycle Bin namespace.");
        }
        catch (UnauthorizedAccessException) { }

        Recycle(path);
        var folderName = $"PNT-shell-{Guid.NewGuid():N}";
        var folder = Path.Combine(drive, folderName);
        Directory.CreateDirectory(Path.Combine(folder, "nested"));
        File.WriteAllText(Path.Combine(folder, "nested", "child.txt"), saved);
        Recycle(folder);
        item = Deletion(folderName);
        if (Directory.Exists(folder) || File.ReadAllText(Path.Combine(bucket, item.WindowsName!, "nested", "child.txt")) != saved)
            throw new Exception("Windows did not recycle the PNT folder and its contents.");
        var emptied = SHEmptyRecycleBin(IntPtr.Zero, drive, 7);
        if (emptied < 0 || !SpinWait.SpinUntil(() => !core.UseFiles(files => files.ListTrash("general"), default)
            .Any(value => value.WindowsOwner == owner), TimeSpan.FromSeconds(3)))
            throw new Exception($"Windows did not empty the isolated PNT Recycle Bin (0x{emptied:X8}).");
        Console.WriteLine("PASS: Windows Shell recycle, Recycle Bin enumeration, restore, SID isolation and emptying.");

        StorageTrashItem Deletion(string fileName) => core.UseFiles(files => files.ListTrash("general"), default)
            .SingleOrDefault(value => value.WindowsOwner == owner && value.Path.EndsWith("/" + fileName, StringComparison.OrdinalIgnoreCase))
            ?? throw new Exception($"Windows Shell produced no PNT trash record for {fileName}.");

        static void Recycle(string file)
        {
            var type = Type.GetTypeFromCLSID(new("3AD05575-8857-4850-9277-11B85BDB8E09"))!;
            var operation = (IFileOperation)Activator.CreateInstance(type)!;
            var itemType = new Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE");
            Marshal.ThrowExceptionForHR(SHCreateItemFromParsingName(file, IntPtr.Zero, ref itemType, out var item));
            try
            {
                // FOFX_RECYCLEONDELETE | FOFX_EARLYFAILURE | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI.
                operation.SetOperationFlags(0x180454);
                operation.DeleteItem(item, IntPtr.Zero);
                operation.PerformOperations();
                operation.GetAnyOperationsAborted(out var aborted);
                if (aborted) throw new Exception("Windows Shell did not recycle the isolated PNT item.");
            }
            finally
            {
                Marshal.Release(item);
                Marshal.FinalReleaseComObject(operation);
            }
        }
    }

    [ComImport, Guid("947AAB5F-0A5C-4C13-B4D6-4BF7836FC9F8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IFileOperation
    {
        void Advise();
        void Unadvise();
        void SetOperationFlags(uint flags);
        void SetProgressMessage();
        void SetProgressDialog();
        void SetProperties();
        void SetOwnerWindow();
        void ApplyPropertiesToItem();
        void ApplyPropertiesToItems();
        void RenameItem();
        void RenameItems();
        void MoveItem();
        void MoveItems();
        void CopyItem();
        void CopyItems();
        void DeleteItem(IntPtr item, IntPtr progress);
        void DeleteItems();
        void NewItem();
        void PerformOperations();
        void GetAnyOperationsAborted([MarshalAs(UnmanagedType.Bool)] out bool aborted);
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    static extern int SHCreateItemFromParsingName(string path, IntPtr bindContext, ref Guid iid, out IntPtr item);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    static extern int SHEmptyRecycleBin(IntPtr window, string root, uint flags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool GetVolumeNameForVolumeMountPoint(string root, StringBuilder name, int length);

    static void CheckWebAssetRead(StorageControl core, string system)
    {
        var revision = new string('a', 40);
        var expected = "ACP direct file"u8.ToArray();
        var path = Path.Combine(system, "var", "www", "html", "index.html");
        var fetched = 0;
        core.WebAssetReader = async (asset, token) =>
        {
            if (asset != "index.html") return null;
            Interlocked.Increment(ref fetched);
            await core.StoreWebReplica(revision, asset, expected, token);
            return expected;
        };
        if (!File.ReadAllBytes(path).SequenceEqual(expected) || fetched == 0)
            throw new Exception("WinFsp did not fetch the uncached ACP file on its first direct read.");
        core.WebAssetReader = null;
        if (!File.ReadAllBytes(path).SequenceEqual(expected))
            throw new Exception("WinFsp did not reopen the persisted ACP file.");
        Console.WriteLine("PASS: direct WinFsp reads fetch and persist an ordinary ACP file.");
    }

    static void CheckAuditMode(string folder, Action<bool> freeze)
    {
        var path = Path.Combine(folder, "audit.txt");
        File.WriteAllText(path, "original");
        using (var existing = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite, bufferSize: 1))
        {
            freeze(true);
            try
            {
                Denied(() => existing.WriteByte(0));
                Denied(() => File.Create(Path.Combine(folder, "audit-denied.txt")).Dispose());
                using var reader = new StreamReader(new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite));
                if (reader.ReadToEnd() != "original")
                    throw new Exception("WinFsp audit changed existing data or blocked reads.");
            }
            finally { freeze(false); }
            existing.Position = 0;
            existing.WriteByte((byte)'O');
            existing.Flush();
        }
        if (File.ReadAllText(path) != "Original") throw new Exception("WinFsp remained read-only after audit.");
        File.Delete(path);
        Console.WriteLine("PASS: native WinFsp audit blocks existing handles and resumes writes on the same mount.");

        static void Denied(Action write)
        {
            try { write(); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException) { return; }
            throw new Exception("WinFsp accepted a write during audit.");
        }
    }

    static StorageSystemLocalFiles PrepareLocalProjection(string root)
    {
        var folder = Directory.CreateDirectory(Path.Combine(root, "diagnostics")).FullName;
        var path = Path.Combine(folder, "fixture.log");
        var bytes = new byte[300_000];
        new Random(42).NextBytes(bytes);
        File.WriteAllBytes(path, bytes);
        var source = new StorageSystemLocalFiles.Source("/var/logs/local/fixture.log", path, AppendOnly: true);
        var files = new StorageSystemLocalFiles([source]);
        var snapshot = files.Describe(source) ?? throw new Exception("The local projection rejected a regular file.");
        File.AppendAllText(path, "appended");
        var read = snapshot.Read(31, 280_000, default).SelectMany(chunk => chunk.ToArray()).ToArray();
        if (!read.AsSpan().SequenceEqual(bytes.AsSpan(31, 280_000)) || snapshot.Read(0, null, default).Sum(chunk => chunk.Length) != bytes.Length)
            throw new Exception("The local file projection changed bytes or exceeded the opened size.");

        var replacement = Path.Combine(folder, "replacement.log");
        File.WriteAllBytes(replacement, bytes);
        File.Move(replacement, path, overwrite: true);
        try
        {
            _ = snapshot.Read(0, 16, default).First();
            throw new Exception("The local projection mixed bytes from the live file and its replacement.");
        }
        catch (IOException) { }

        var junction = Directory.CreateDirectory(Path.Combine(root, "diagnostics-link")).FullName;
        try
        {
            SetJunction(junction, folder);
            if (files.Describe(source with { PhysicalPath = Path.Combine(junction, "fixture.log") }) is not null)
                throw new Exception("The local projection followed an NTFS junction.");
        }
        finally { Directory.Delete(junction); }
        return files;
    }

    static void CheckLocalProjectionAccess(string system)
    {
        var folder = Path.Combine(system, "var", "logs", "local");
        var path = Path.Combine(folder, "fixture.log");
        if (!Directory.EnumerateFiles(folder).Select(Path.GetFileName).Contains("fixture.log"))
            throw new Exception("WinFsp did not expose the local log in the system namespace.");
        try
        {
            _ = File.ReadAllBytes(path);
            throw new Exception("WinFsp exposed an administrator-only local log to a standard user.");
        }
        catch (UnauthorizedAccessException) { }
        Console.WriteLine("PASS: bounded local file reads, rotation detection, NTFS junction rejection and WinFsp protection of local logs.");
    }

    static void CheckLinks(string volume, string nativeFolder, string folder, string file)
    {
        const uint supportsReparsePoints = 0x80, supportsHardLinks = 0x00400000;
        if (!GetVolumeInformation(volume, IntPtr.Zero, 0, out _, out _, out var features, IntPtr.Zero, 0))
            throw NativeError("WinFsp GetVolumeInformation");
        if ((features & (supportsReparsePoints | supportsHardLinks)) != 0)
            throw new Exception("WinFsp advertises link creation in PNT Storage.");

        const uint allowUnprivilegedCreate = 2, directoryLink = 1;
        var hard = Path.Combine(folder, "hard-link.txt");
        var symbolic = Path.Combine(folder, "symbolic-link.txt");
        var junction = Path.Combine(folder, "symbolic-directory");
        if (CreateHardLink(hard, file, IntPtr.Zero) || CreateSymbolicLink(symbolic, file, allowUnprivilegedCreate) ||
            CreateSymbolicLink(junction, folder, allowUnprivilegedCreate | directoryLink) ||
            Directory.EnumerateFileSystemEntries(folder).Any(path => path == hard || path == symbolic || path == junction))
            throw new Exception("A rejected link operation left an entry on the WinFsp volume.");

        var outsideLink = Path.Combine(nativeFolder, "outside-link.txt");
        if (CreateSymbolicLink(outsideLink, file, allowUnprivilegedCreate))
        {
            try { CheckContents(outsideLink); }
            finally { File.Delete(outsideLink); }
            Console.WriteLine("PASS: WinFsp rejects in-volume links and allows reads through an external Windows symbolic link.");
            return;
        }
        if (Marshal.GetLastPInvokeError() != 1314) throw NativeError("External CreateSymbolicLink");

        var outsideJunction = Path.Combine(nativeFolder, "outside-junction");
        Directory.CreateDirectory(outsideJunction);
        try
        {
            SetJunction(outsideJunction, folder);
            CheckContents(Path.Combine(outsideJunction, Path.GetFileName(file)));
        }
        finally { Directory.Delete(outsideJunction); }
        Console.WriteLine("PASS: WinFsp rejects in-volume links and allows reads through an external NTFS junction.");

        void CheckContents(string path)
        {
            if (File.ReadAllText(path) != "write append" || File.ReadAllText(file) != "write append")
                throw new Exception("The external link did not resolve to the original content on WinFsp.");
        }
    }

    static void SetJunction(string path, string target)
    {
        using var handle = CreateFile(path, 0x40000000, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
        if (handle.IsInvalid) throw NativeError("Open external junction");

        // Windows mount-point reparse data stores the substitute name and display name separately.
        var substitute = Encoding.Unicode.GetBytes("\\??\\" + target);
        var display = Encoding.Unicode.GetBytes(target);
        var data = new byte[20 + substitute.Length + display.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(data, 0xA0000003);
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(4), checked((ushort)(data.Length - 8)));
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(10), checked((ushort)substitute.Length));
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(12), checked((ushort)(substitute.Length + 2)));
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(14), checked((ushort)display.Length));
        substitute.CopyTo(data, 16);
        display.CopyTo(data, 18 + substitute.Length);
        if (!DeviceIoControl(handle, 0x000900A4, data, data.Length, [], 0, out _, IntPtr.Zero))
            throw NativeError("Set external NTFS junction");
    }

    static IOException NativeError(string operation) => new($"{operation} failed with {Marshal.GetLastPInvokeError()}.");

    static void CheckHiddenNames(string folder)
    {
        var dotFile = Path.Combine(folder, ".hidden-file");
        var dotDirectory = Path.Combine(folder, ".hidden-folder");
        var visibleFile = Path.Combine(folder, "visible-file");
        var visibleDirectory = Path.Combine(folder, "visible-folder");
        const FileAttributes hidden = FileAttributes.Hidden;
        const FileAttributes retained = FileAttributes.NotContentIndexed;
        bool Hidden(string path) => (File.GetAttributes(path) & hidden) != 0;

        File.WriteAllText(dotFile, "hidden content");
        Directory.CreateDirectory(dotDirectory);
        var visible = Directory.EnumerateFileSystemEntries(folder, "*", new EnumerationOptions { AttributesToSkip = hidden });
        if (!Hidden(dotFile) || !Hidden(dotDirectory) || visible.Contains(dotFile) || visible.Contains(dotDirectory) ||
            File.ReadAllText(dotFile) != "hidden content")
            throw new Exception("WinFsp must report leading-dot files and directories as hidden and keep them accessible by name.");

        File.SetAttributes(dotFile, File.GetAttributes(dotFile) | retained);
        File.Move(dotFile, visibleFile);
        Directory.Move(dotDirectory, visibleDirectory);
        if (Hidden(visibleFile) || Hidden(visibleDirectory) || (File.GetAttributes(visibleFile) & retained) == 0 ||
            !visible.Contains(visibleFile) || !visible.Contains(visibleDirectory))
            throw new Exception("Removing the leading dot must clear derived Hidden and keep manually set attributes.");

        File.Move(visibleFile, dotFile);
        if (!Hidden(dotFile)) throw new Exception("Adding the leading dot must set Hidden.");
        File.Move(dotFile, visibleFile);
        File.SetAttributes(visibleFile, hidden | retained);
        File.Move(visibleFile, dotFile);
        File.Move(dotFile, visibleFile);
        if (!Hidden(visibleFile)) throw new Exception("Removing the leading dot must preserve an explicitly stored Hidden attribute.");

        File.Delete(visibleFile);
        Directory.Delete(visibleDirectory);
        Console.WriteLine("PASS: native WinFsp derives Hidden from leading dots and preserves explicitly stored attributes.");
    }

    static void CheckBasicInformation(string folder)
    {
        var directory = Path.Combine(folder, "Folder With Spaces");
        Directory.CreateDirectory(directory);
        var created = new DateTime(2024, 2, 3, 4, 5, 6, DateTimeKind.Utc);
        var modified = created.AddDays(1);
        Directory.SetCreationTimeUtc(directory, created);
        Directory.SetLastWriteTimeUtc(directory, modified);
        File.SetAttributes(directory, FileAttributes.Hidden);
        if (Directory.GetCreationTimeUtc(directory) != created || Directory.GetLastWriteTimeUtc(directory) != modified ||
            (File.GetAttributes(directory) & (FileAttributes.Directory | FileAttributes.Hidden)) != (FileAttributes.Directory | FileAttributes.Hidden))
            throw new Exception("WinFsp did not retain directory attributes and timestamps.");

        var file = Path.Combine(directory, "file.txt");
        File.WriteAllText(file, "data");
        File.SetCreationTimeUtc(file, created);
        File.SetLastAccessTimeUtc(file, modified);
        File.SetAttributes(file, FileAttributes.Hidden | FileAttributes.Archive);
        using (var write = File.OpenHandle(file, FileMode.Open, FileAccess.ReadWrite))
        {
            RandomAccess.Write(write, "D"u8, 0);
            var ticks = modified.ToFileTimeUtc();
            if (!SetFileTime(write, IntPtr.Zero, IntPtr.Zero, ref ticks))
                throw new IOException($"WinFsp SetFileTime failed with {Marshal.GetLastPInvokeError()}.");
        }

        var renamed = Path.Combine(directory, "renamed.txt");
        File.Move(file, renamed);
        if (File.GetCreationTimeUtc(renamed) != created || File.GetLastAccessTimeUtc(renamed) != modified ||
            File.GetLastWriteTimeUtc(renamed) != modified || File.GetAttributes(renamed) != (FileAttributes.Hidden | FileAttributes.Archive) ||
            File.ReadAllText(renamed) != "Data")
            throw new Exception("WinFsp lost file attributes, timestamps or data during write, close or rename.");
        File.Delete(renamed);
        Directory.Delete(directory);
    }

    static void CheckProperties(string path)
    {
        using var read = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var info = Control(read, WindowsStorageProperties.QueryCode, "info");
        if (!info.Contains("Область\tgeneral", StringComparison.Ordinal)) throw new Exception("The ordinary user cannot inspect the mounted file.");
        if (!info.Contains("На этом узле\t100 %\n", StringComparison.Ordinal) ||
            !info.Contains("Отказоустойчивость\t0,00\n", StringComparison.Ordinal))
            throw new Exception("One local copy must give full local placement and no tolerance for node failures.");
        var blocks = Control(read, WindowsStorageProperties.QueryCode, "blocks\t0");
        if (blocks.Split('\n')[1].Split('\t') is not ["0", "12", { Length: 64 }, { Length: > 0 }, "—", "0"])
            throw new Exception("The block page must report the local extent and zero remote copies.");
        var versions = Control(read, WindowsStorageProperties.QueryCode, "versions\t0");
        var previous = versions.Split('\n').Skip(1).Select(line => line.Split('\t')).Single(row => row is [_, _, "5", _, ""])[0];
        var denied = false;
        try { Control(read, WindowsStorageProperties.RestoreCode, previous); }
        catch (IOException) { denied = true; }
        if (!denied) throw new Exception("A read-only handle could request restoration.");
        using (var write = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete))
            if (!Control(write, WindowsStorageProperties.RestoreCode, previous).StartsWith("PNT1\t", StringComparison.Ordinal))
                throw new Exception("A writable file handle could not restore the selected version.");
        if (File.ReadAllText(path) != "write") throw new Exception("The restored version did not become the current content.");
        File.WriteAllText(path, "write append");
    }

    static void CheckPriorities(string root)
    {
        string directory = Path.Combine(root, "priorities");
        string existing = Path.Combine(directory, "existing.txt");
        string nested = Path.Combine(directory, "nested");
        string created = Path.Combine(directory, "new.txt");
        string createdDirectory = Path.Combine(directory, "new-directory");
        string moved = Path.Combine(nested, "moved.txt");
        Directory.CreateDirectory(nested);
        File.WriteAllText(existing, "existing");

        using (var readDirectory = OpenDirectory(directory, write: false))
        {
            var info = Control(readDirectory, WindowsStorageProperties.QueryCode, "info");
            if (!info.Contains("Папка\tpriorities\n", StringComparison.Ordinal))
                throw new Exception("The directory handle did not expose PNT folder properties.");
            try
            {
                Control(readDirectory, WindowsStorageProperties.PriorityCode, "priority\thigh\t0");
                throw new Exception("A read-only directory handle could change replication priority.");
            }
            catch (IOException) { }
        }
        using (var writeDirectory = OpenDirectory(directory, write: true))
        {
            CheckPriorityChange(writeDirectory, "high", recursive: false);
            CheckPriority(directory, "High");
            CheckPriority(existing, "Medium");
            CheckPriority(nested, "Medium");
            File.WriteAllText(created, "new");
            Directory.CreateDirectory(createdDirectory);
            CheckPriority(created, "High");
            CheckPriority(createdDirectory, "High");
            File.Move(created, moved);
            CheckPriority(moved, "High");
            using (var writeFile = File.OpenHandle(moved, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete))
                CheckPriorityChange(writeFile, "medium", recursive: false);
            CheckPriority(moved, "Medium");

            CheckPriorityChange(writeDirectory, "low", recursive: true);
            foreach (var path in new[] { directory, existing, nested, moved, createdDirectory }) CheckPriority(path, "Low");
        }
        File.Delete(existing);
        File.Delete(moved);
        Directory.Delete(nested);
        Directory.Delete(createdDirectory);
        Directory.Delete(directory);
        Console.WriteLine("PASS: WinFsp priority access, one-time inheritance, moves and recursive changes.");
    }

    static SafeFileHandle OpenDirectory(string path, bool write)
    {
        const uint genericRead = 0x80000000, genericWrite = 0x40000000, backupSemantics = 0x02000000;
        var handle = CreateFile(path, genericRead | (write ? genericWrite : 0), 7, IntPtr.Zero, 3, backupSemantics, IntPtr.Zero);
        if (!handle.IsInvalid) return handle;
        var error = Marshal.GetLastPInvokeError();
        handle.Dispose();
        throw new IOException($"Opening the WinFsp directory failed with {error}.");
    }

    static void CheckPriority(string path, string expected)
    {
        using var file = Directory.Exists(path) ? OpenDirectory(path, write: false) :
            File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var actual = Control(file, WindowsStorageProperties.QueryCode, "priority");
        if (!actual.StartsWith($"PNT1\t-1\n{expected}\t1\n", StringComparison.Ordinal))
            throw new Exception($"PNT properties did not report priority {expected} for {path}: {actual}");
    }

    static void CheckPriorityChange(SafeFileHandle file, string priority, bool recursive)
    {
        var actual = Control(file, WindowsStorageProperties.PriorityCode, $"priority\t{priority}\t{(recursive ? 1 : 0)}");
        if (!actual.StartsWith("PNT1\t", StringComparison.Ordinal))
            throw new Exception($"PNT properties did not save priority {priority}: {actual}");
    }

    static string Control(SafeFileHandle file, uint code, string command)
    {
        var input = Encoding.Unicode.GetBytes(command);
        var output = new byte[WindowsStorageProperties.BufferSize];
        if (!DeviceIoControl(file, code, input, input.Length, output, output.Length, out var returned, IntPtr.Zero))
            throw new IOException($"WinFsp control failed with {Marshal.GetLastPInvokeError()}.");
        return Encoding.Unicode.GetString(output, 0, returned);
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool DeviceIoControl(SafeFileHandle file, uint code, byte[] input, int inputLength,
        [Out] byte[] output, int outputLength, out int returned, IntPtr overlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool SetFileTime(SafeFileHandle file, IntPtr creationTime, IntPtr lastAccessTime, ref long lastWriteTime);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool GetVolumeInformation(string root, IntPtr label, uint labelSize, out uint serial, out uint maxComponentLength,
        out uint flags, IntPtr filesystemName, uint filesystemNameSize);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    static extern bool CreateSymbolicLink(string link, string target, uint flags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool CreateHardLink(string link, string existing, IntPtr reserved);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security, uint mode, uint flags, IntPtr template);
}
