using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Pnt;

static class StorageChecks
{
    static void Require(bool condition, string message) { if (!condition) throw new Exception(message); }
    static void Reject(Action action)
    {
        try { action(); }
        catch (Exception e) when (e is IOException or ArgumentException or UnauthorizedAccessException) { return; }
        throw new Exception("Storage operation unexpectedly succeeded.");
    }

    sealed class ShortReads(byte[] bytes) : MemoryStream(bytes)
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default) =>
            base.ReadAsync(buffer[..Math.Min(977, buffer.Length)], token);
    }

    sealed class DelayedRead(byte[] bytes, Task ready) : MemoryStream(bytes)
    {
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
        {
            await ready.WaitAsync(token);
            return await base.ReadAsync(buffer, token);
        }
    }

    sealed class BrokenRead : MemoryStream
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default) =>
            ValueTask.FromException<int>(new IOException("Abrupt disconnect"));
    }

    sealed class UnknownLength : MemoryStream
    {
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
    }

    static async Task CheckChunking()
    {
        var sample = new byte[12 * 1024 * 1024];
        uint sequence = 0x12345678;
        for (var i = 0; i < sample.Length; i++)
        {
            sequence ^= sequence << 13; sequence ^= sequence >> 17; sequence ^= sequence << 5;
            sample[i] = (byte)sequence;
        }
        var expected = new List<string>();
        using (var input = new MemoryStream(sample))
        {
            var offset = 0;
            await foreach (var chunk in StorageChunker.Split(input))
            {
                Require(chunk.Length <= StorageChunker.Maximum && (chunk.Length >= StorageChunker.Minimum ||
                    offset + chunk.Length == sample.Length), "Chunk bounds were not observed.");
                Require(sample.AsSpan(offset, chunk.Length).SequenceEqual(chunk), "Chunking changed the byte stream.");
                offset += chunk.Length;
                expected.Add(Convert.ToHexString(SHA256.HashData(chunk)));
            }
            Require(offset == sample.Length, "Chunking lost data.");
        }
        var actual = new List<string>();
        using (var input = new ShortReads(sample))
            await foreach (var chunk in StorageChunker.Split(input)) actual.Add(Convert.ToHexString(SHA256.HashData(chunk)));
        Require(actual.SequenceEqual(expected), "Chunk boundaries depend on stream read size.");
        Require(Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(string.Join(':', actual)))) ==
            "D27FCC0D9E0E88AB0CA9D53AD5908FF2C5B896C207DF275C511DC38354CFD0FF", "The fastcdc-v1 profile changed.");
        using var shifted = new MemoryStream(new byte[] { 11, 29, 5, 14 }.Concat(sample).ToArray());
        var shared = 0;
        await foreach (var chunk in StorageChunker.Split(shifted))
            if (expected.Contains(Convert.ToHexString(SHA256.HashData(chunk)))) shared++;
        Require(shared >= 3, "FastCDC did not recover common boundaries after insertion.");
        Require(await FirstBlockSize() == StorageChunker.Maximum, "Repetitive data was not cut at the upper limit.");
    }

    static async Task<int> FirstBlockSize()
    {
        using var input = new MemoryStream(new byte[StorageChunker.Maximum + 1]);
        await foreach (var chunk in StorageChunker.Split(input)) return chunk.Length;
        return 0;
    }

    internal static async Task Run(string directory)
    {
        await CheckChunking();
        var ownerDirectory = Path.Combine(directory, "owner-fixture");
        var owner = new StorageOwnerFiles(ownerDirectory);
        var ownerData = "owner-local"u8.ToArray();
        owner.Write("first.json", ownerData);
        owner.Write("second.json", ownerData);
        Require(Directory.GetFiles(Path.Combine(ownerDirectory, "blocks")).Length == 1 &&
            owner.Read("first.json")!.SequenceEqual(ownerData) && owner.Read("second.json")!.SequenceEqual(ownerData),
            "Owner files did not deduplicate their local block without losing independent manifests.");
        var root = Path.Combine(directory, "blocks-fixture");
        Directory.CreateDirectory(root);
        var metadata = Path.Combine(root, "metadata");
        var first = Directory.CreateDirectory(Path.Combine(root, "volume-a")).FullName;
        var second = Directory.CreateDirectory(Path.Combine(root, "volume-b")).FullName;
        var mount = Directory.CreateDirectory(Path.Combine(root, "mount")).FullName;
        using var device = StorageDisk.Open(root);
        if (OperatingSystem.IsLinux() && new DriveInfo(root).DriveFormat.Equals("btrfs", StringComparison.OrdinalIgnoreCase))
        {
            const string prefix = "linux:9123683e:";
            Require(device.SupportsBlocks && device.Identity.StartsWith(prefix, StringComparison.Ordinal) &&
                Guid.TryParseExact(device.Identity[prefix.Length..], "N", out var fsid) && fsid != Guid.Empty,
                "Btrfs must support blocks and use the full filesystem UUID for shared capacity.");
        }
        if (!device.SupportsBlocks)
        {
            Console.WriteLine("PASS: FastCDC. SKIP: set PNT_STORAGE_TEST_DIR to a local durable filesystem for block checks.");
            return;
        }
        await CheckDefaultVolume(root);
        await CheckAuditFreeze(root);
        await CheckAdministrativeReports(root);
        await CheckPinnedEvacuation(root);
        await CheckVolumeBalancing(root, device.Space().AllocationUnit);
        await CheckFileCoverage(root);
        await CheckAreaStatus(root);
        await CheckWebAdministration(root);
        await CheckTrash(root);
        var domain = Guid.NewGuid();
        var sample = Enumerable.Range(0, 900_000).Select(i => (byte)(i % 251)).ToArray();
        StorageVolume a, b;
        StorageBlockId orphan;
        StorageBlockId missing;
        using (var store = new StorageBlockStore(metadata, mount, "fixture", 0))
        {
            Reject(() => store.Add(mount, 20_000_000, 0, 0));
            a = store.Add(first, 20_000_000, 0, 50);
            b = store.Add(second, 20_000_000, 15_000, 5);
            Require(store.Add(first, 20_000_000, 0, 50).Id == a.Id, "Registration was not idempotent.");
            var status = store.Status();
            Require(status.Volumes.Length == 2 && status.Volumes.All(v => v.Disk == status.Volumes[0].Disk) &&
                status.Capacity == device.Space().Total, "Physical capacity was counted twice.");
            var pool = store.PoolSpace();
            Require(pool.ReservePercent == 10 && pool.Capacity == 36_000_000 && pool.Reserve == 4_000_000,
                "The reserve was calculated separately for directories on the same disk.");
            Require(StorageBlockStore.PercentOf(50_000_000, 10) + StorageBlockStore.PercentOf(27_000_000, 10) == 7_700_000,
                "The two-node example did not reserve 7.7 out of 77.");
            var replica = store.Put(domain, "cache"u8, cache: ("0000000000000001", Guid.NewGuid()));
            Require(!store.HasStable(replica.Block, default) && store.CachedReplicas().Length == 1,
                "A disposable copy was advertised as permanent.");
            var reclaimable = store.CachedReplicas().Single();
            Require(!store.Evict(reclaimable, _ => false, default) && store.Read(replica.Block).Length == 5,
                "A copy was removed without a positive safety check.");
            Require(store.Evict(reclaimable, _ => true, default), "A verified disposable copy did not release space.");
            Reject(() => store.Read(replica.Block));
            replica = store.Put(domain, "cache"u8, cache: ("0000000000000001", Guid.NewGuid()));
            Require(store.Put(domain, "cache"u8).Reused && store.HasStable(replica.Block, default) && store.CachedReplicas().Length == 0,
                "A deduplicated primary write did not protect its physical copy from eviction.");
            using (var stream = new ShortReads(new byte[StorageChunker.Maximum + 1]))
            {
                using var reconstructed = new MemoryStream();
                await foreach (var part in store.PutStream(Guid.Parse("e4b5cf36-460b-4150-8d1b-7a73a94e4093"), stream))
                    reconstructed.Write(store.Read(part.Block));
                Require(reconstructed.Length == stream.Length && reconstructed.ToArray().All(value => value == 0),
                    "The core could not reconstruct the stream from its block receipts.");
            }
            var copies = await Task.WhenAll(Enumerable.Range(0, 12).Select(_ => Task.Run(() => store.Put(domain, sample))));
            Require(copies.Count(copy => !copy.Reused) == 1 && copies.All(copy => copy.Volume == a.Id),
                "Concurrent deduplication or volume priority failed.");
            var id = copies[0].Block;
            Require(store.Read(id).SequenceEqual(sample), "Published block cannot be read.");
            Require(!store.Put(Guid.NewGuid(), sample).Reused, "Dedup crossed its trust domain.");
            Require(store.Status().Volumes.Single(v => v.Id == a.Id).Used > 0, "Volume quota did not charge stored blocks.");
            Reject(() => store.Remove(a.Id));
            var original = StorageBlockFile.Name(first, id);
            using (var corrupt = new FileStream(original, FileMode.Open, FileAccess.Write, FileShare.None))
            {
                corrupt.Seek(-1, SeekOrigin.End);
                corrupt.WriteByte(255);
            }
            Reject(() => store.Read(id));
            Require(!File.Exists(original) && Directory.EnumerateFiles(Path.Combine(first, "quarantine")).Count() == 1,
                "Corrupt block was not isolated.");
            missing = store.Put(domain, sample).Block;
            store.Configure(a.Id, limit: 1);
            var redirected = store.Put(domain, [2, 4, 9]);
            Require(redirected.Volume == b.Id, "Full area did not fall back to another area.");
            using (var limited = new StorageBlockStore(Path.Combine(root, "low-metadata"), mount, "fixture-low", long.MaxValue))
            {
                var tooSmall = Directory.CreateDirectory(Path.Combine(root, "low-volume")).FullName;
                var area = limited.Add(tooSmall, 20_000_000, 0, 0);
                Reject(() => limited.Put(domain, [49, 37]));
                await limited.Detach(area.Id, default);
                limited.Remove(area.Id);
            }
            var unit = device.Space().AllocationUnit;
            var allowed = (65_536L + StorageBlockFile.HeaderSize + unit - 1) / unit * unit;
            var before = store.Status().Volumes.Single(v => v.Id == b.Id).Used;
            store.PoolReserve(0);
            store.Configure(b.Id, limit: before + 2 * allowed);
            var outcomes = await Task.WhenAll(Enumerable.Range(1, 8).Select(value => Task.Run(() =>
            {
                var bytes = new byte[65_536];
                bytes[0] = (byte)value;
                try { store.Put(domain, bytes); return true; }
                catch (IOException) { return false; }
            })));
            Require(outcomes.Count(success => success) == 2, "Concurrent reservations exceeded the quota.");
            store.PoolReserve(10);
            store.Configure(b.Id, limit: 20_000_000, mode: StorageVolumeMode.ReadOnly);
            Require(store.Read(redirected.Block).SequenceEqual(new byte[] { 2, 4, 9 }), "Read-only area rejected existing data.");
            Reject(() => store.Put(domain, [42]));
            store.Configure(b.Id, mode: StorageVolumeMode.ReadWrite);

            var staging = Directory.CreateDirectory(Path.Combine(second, "staging"));
            File.WriteAllText(Path.Combine(staging.FullName, Guid.NewGuid().ToString("N") + ".part"), "incomplete");
            // Simulate termination after an atomic rename and before committing the SQLite index.
            var orphanData = new byte[] { 6, 9, 11, 28 };
            orphan = StorageBlockFile.Identify(domain, orphanData);
            var destination = StorageBlockFile.Name(second, orphan);
            Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
            var temp = Path.Combine(staging.FullName, Guid.NewGuid().ToString("N") + ".part");
            StorageBlockFile.Stage(temp, orphan, orphanData);
            StorageDisk.Publish(temp, destination);
            File.Delete(StorageBlockFile.Name(first, missing));
        }
        using (var store = new StorageBlockStore(metadata, mount, "fixture", 0))
        {
            Require(store.Read(orphan).SequenceEqual(new byte[] { 6, 9, 11, 28 }), "Startup did not recover an orphaned valid block.");
            Reject(() => store.Read(missing));
            Require(!Directory.EnumerateFiles(Path.Combine(second, "staging")).Any(), "Startup retained a partial temporary file.");
            // The configured pathname mounts over a different directory during a disk outage.
            var hidden = Path.Combine(root, "volume-b-detached");
            Directory.Move(second, hidden);
            Directory.CreateDirectory(second);
            Require(store.Status().Volumes.Single(v => v.Id == b.Id).State == StorageVolumeMode.Offline,
                "A replacement path was mistaken for the configured volume.");
            Reject(() => store.Read(orphan));
            Reject(() => store.Put(domain, [98, 2]));
            Require(!Directory.EnumerateFileSystemEntries(second).Any(), "Storage wrote below an offline mount.");
            Directory.Delete(second);
            Directory.Move(hidden, second);
            Require(store.Read(orphan).Length == 4 && store.Scrub(b.Id).Single().Verified > 0, "Volume could not resume after returning.");
            var failedDrain = store.Drain(b.Id, CancellationToken.None);
            Require(failedDrain.Moved == 0 && failedDrain.Remaining > 0 && store.Read(orphan).Length == 4,
                "A drain without destination space lost a source block.");
            store.Configure(a.Id, limit: 20_000_000, systemReserve: 20_000_000);
            Require(store.Status().Volumes.Single(volume => volume.Id == a.Id).Writable == 0,
                "User writes could consume the system reserve.");
            var system = store.Put(StorageMetadata.SystemArea, [71, 11]);
            Require(system.Volume == a.Id, "System blocks could not use the reserved space.");
            store.Configure(a.Id, systemReserve: 0);
            var completeDrain = store.Drain(b.Id, CancellationToken.None);
            Require(completeDrain.Moved > 0 && completeDrain.Remaining == 0 && store.Read(orphan).Length == 4,
                "Drain did not preserve blocks on another volume.");
            store.Remove(b.Id);
            Require(store.Read(orphan).Length == 4, "Removing the evacuated volume lost its blocks.");
            await CheckFileSystem(store);
            await CheckDistributionConflicts(store);
        }
        Console.WriteLine("PASS: FastCDC, multi-volume accounting, quotas, concurrent reservations, CAS, durable publish, corruption, index recovery, offline volume");
    }

    static async Task CheckDefaultVolume(string root)
    {
        var installation = Directory.CreateDirectory(Path.Combine(root, "installed-pnt")).FullName;
        var data = Directory.CreateDirectory(Path.Combine(root, "default-volume-data")).FullName;
        var path = Path.Combine(installation, "blocks");
        using var identity = Certificate.Load(Path.Combine(data, "node.pfx"));
        var node = Certificate.Id(identity);
        var mountRoot = Path.Combine(installation, "storage");
        var metadata = Path.Combine(data, "storage", "metadata");
        var diagnostic = Path.Combine(data, "startup-fixture.log");
        File.WriteAllText(diagnostic, "startup failure outside Storage");
        var localFiles = new StorageSystemLocalFiles([new("/var/logs/local/startup.log", diagnostic)]);
        Guid id;
        StorageRead read;
        using (var service = new StorageControl(data, node, identity, installationDirectory: installation, systemLocalFiles: localFiles))
        {
            using var db = new Store(Path.Combine(data, "pnt.db"));
            var host = new Service(db, identity, 0) { Storage = service };
            var running = host.Run();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            try
            {
                // No Storage command or native mount brings up this service's volume.
                while (!File.Exists(Path.Combine(path, "volume.json")))
                {
                    if (running.IsCompleted) await running;
                    await Task.Delay(50, timeout.Token);
                }
                var volume = service.VolumeStatus(timeout.Token).Volumes.Single();
                Require(volume.Path == path && volume.Mode == StorageVolumeMode.ReadWrite && volume.Writable > 0,
                    "The default volume is not writable.");
                id = volume.Id;
                await CheckMountedWrites(service, new StorageNetwork(db, identity), timeout.Token);
                await CheckSystemNamespace(service, node, timeout.Token);
                read = await service.UseFilesAsync(async files =>
                {
                    await files.Write("general", "/boot.bin", new MemoryStream([17, 9, 34]), null, timeout.Token);
                    return files.Open("general", "/boot.bin");
                }, timeout.Token);
            }
            finally
            {
                host.Stop();
                await running.WaitAsync(TimeSpan.FromSeconds(15));
            }
        }
        var manualPath = Directory.CreateDirectory(Path.Combine(root, "configured-volume")).FullName;
        Guid manualId;
        var generalBlock = StorageBlockFile.Identify(StorageMetadata.General, new byte[] { 17, 9, 34 });
        StorageBlockId systemBlock;
        using (var blocks = new StorageBlockStore(metadata, mountRoot, node))
        {
            systemBlock = blocks.Put(StorageMetadata.SystemArea, "default-system"u8).Block;
            Require((await blocks.Detach(id, default)).Mode == StorageVolumeMode.Draining,
                "Detachment with no destination must leave the source in no-new-blocks mode.");
            var waiting = blocks.Status().Volumes.Single();
            Require(waiting is { Default: true, State: StorageVolumeMode.Draining, Remaining: > 0 } &&
                blocks.Read(generalBlock).Length == 3, "Detachment did not preserve an untransferred block.");
            Reject(() => blocks.Put(StorageMetadata.General, "new-block-while-draining"u8));
        }
        using (var blocks = new StorageBlockStore(metadata, mountRoot, node))
        {
            Require(blocks.Status().Volumes.Single().Remaining > 0,
                "Restart forgot the incomplete detachment.");
            var manual = blocks.Add(manualPath, 20_000_000, 0, 0);
            manualId = manual.Id;
            blocks.SetBalanceMode("priority");
            Require(blocks.Put(StorageMetadata.General, [19, 25]).Volume == manual.Id,
                "Priority mode did not keep the default volume behind a manually configured volume.");
            await blocks.ResumeVolumeDrains(default, (_, _, _, _) => throw new Exception("A matching local volume was skipped."));
            Require(blocks.Status().Volumes.Single(volume => volume.Id == id).Mode == StorageVolumeMode.Offline &&
                !File.Exists(StorageBlockFile.Name(path, generalBlock)) && File.Exists(StorageBlockFile.Name(manualPath, generalBlock)),
                "A verified local migration did not free the detached volume.");
            blocks.Configure(manualId, mode: StorageVolumeMode.ReadOnly);
            Require(blocks.Put(StorageMetadata.SystemArea, "new-system-on-offline-default"u8).Volume == id &&
                blocks.Read(systemBlock).AsSpan().SequenceEqual("default-system"u8),
                "The default volume did not preserve system storage while offline.");
            blocks.Configure(manualId, mode: StorageVolumeMode.ReadWrite);
        }
        using (var service = new StorageControl(data, node, identity, installationDirectory: installation))
        {
            service.Start(default);
            Require(service.VolumeStatus(default).Volumes.Single(volume => volume.Id == id).Mode == StorageVolumeMode.Offline,
                "Restart reattached an offline default volume.");
            Require(service.UseFiles(files => files.Read(read, 0, null, default).Single().ToArray(), default)
                .SequenceEqual(new byte[] { 17, 9, 34 }), "Detachment made a migrated file unreadable.");
        }
        using (var blocks = new StorageBlockStore(metadata, mountRoot, node))
        {
            blocks.Configure(id, mode: StorageVolumeMode.ReadWrite);
            Reject(() => blocks.Remove(id));
            blocks.EnsureDefaultVolume(path);
            blocks.PoolReserve(100);
            var pressured = blocks.Status();
            Require(pressured is { FreeAfterReserve: 0, PressureDisabled: true } &&
                pressured.Volumes.All(volume => volume.Writable == 0), "The reserve threshold did not suspend every volume.");
            Reject(() => blocks.Put(StorageMetadata.General, "only-system-can-write"u8));
            Require(blocks.Put(StorageMetadata.SystemArea, "system-during-pool-pressure"u8).Volume == id,
                "Pool pressure blocked system storage on the default volume.");
            blocks.PoolReserve(10);
            var files = new StorageFileSystem(blocks, node, identity);
            var restored = files.Read(read, 0, null, default).Single().ToArray();
            Require(restored.SequenceEqual(new byte[] { 17, 9, 34 }), "Reattaching the default volume lost existing data.");
            Require(blocks.Status().Volumes.Single(volume => volume.Id == manualId).Mode == StorageVolumeMode.ReadWrite,
                "The active destination volume changed mode.");
            Require((await blocks.Detach(id, default)).Mode == StorageVolumeMode.Offline, "Default volume could not be detached twice.");
        }
        using (var service = new StorageControl(data, node, identity, installationDirectory: installation))
        {
            service.Start(default);
            Require(service.VolumeStatus(default).Volumes.Single(volume => volume.Default) is { Mode: StorageVolumeMode.Offline } volume &&
                volume.Id == id, "Restart did not retain the disabled default volume and its identity.");
        }
        Console.WriteLine("PASS: default Storage volume identity, pressure, resumable evacuation, system access and local balancing.");
    }

    static async Task CheckPinnedEvacuation(string root)
    {
        var sourcePath = Directory.CreateDirectory(Path.Combine(root, "pinned-source")).FullName;
        var targetPath = Directory.CreateDirectory(Path.Combine(root, "pinned-target")).FullName;
        var targetMetadata = Path.Combine(root, "pinned-target-metadata");
        var targetMount = Path.Combine(root, "pinned-target-mount");
        using var source = new StorageBlockStore(Path.Combine(root, "pinned-source-metadata"),
            Path.Combine(root, "pinned-source-mount"), "0000000000000001", 0);
        var sourceVolume = source.Add(sourcePath, long.MaxValue, 0, 0);
        var receipt = source.Put(StorageMetadata.General, "a retained block"u8);
        Require(source.PinPlacement(receipt.Block, receipt.Volume, default) && source.IsPlacementPinned(receipt.Block),
            "The source could not persist a verified pin.");
        var sourceCopy = source.Metadata(state => state.Locations(receipt.Block).Single());
        Require(!source.TryEvict(sourceCopy, _ => true, default), "Space reclamation evicted a retained block.");
        Require((await source.Detach(sourceVolume.Id, default, (_, _, _) => throw new IOException("Target unavailable"))).Mode
            == StorageVolumeMode.Draining && File.Exists(StorageBlockFile.Name(sourcePath, receipt.Block)),
            "Evacuation released its source before the receiver accepted a pin.");
        using (var target = new StorageBlockStore(targetMetadata, targetMount, "0000000000000002", 0))
        {
            target.Add(targetPath, long.MaxValue, 0, 0);
            await source.ResumeVolumeDrains(default, (_, block, bytes, token) =>
            {
                var saved = target.Put(block.Domain, bytes, token, stableOnly: true);
                Require(saved.Block == block && target.PinPlacement(block, saved.Volume, token), "The receiver did not retain the block.");
                return Task.CompletedTask;
            });
        }
        Require(!File.Exists(StorageBlockFile.Name(sourcePath, receipt.Block)) && !source.IsPlacementPinned(receipt.Block),
            "A confirmed evacuation neither released its source nor transferred custody.");
        using var reopened = new StorageBlockStore(targetMetadata, targetMount, "0000000000000002", 0);
        var targetCopy = reopened.Metadata(state => state.Locations(receipt.Block).Single());
        Require(reopened.IsPlacementPinned(receipt.Block) && !reopened.TryEvict(targetCopy, _ => true, default) &&
            reopened.Read(receipt.Block).AsSpan().SequenceEqual("a retained block"u8),
            "Restart lost the receiver's durable pin or data.");
        reopened.Configure(targetCopy.Volume, mode: StorageVolumeMode.ReadOnly);
        Require(!reopened.PinPlacement(receipt.Block, targetCopy.Volume, default), "A hard read-only volume accepted new custody.");
        Console.WriteLine("PASS: retained blocks survive failed evacuation, transfer custody and persist their receiver pin.");
    }

    static async Task CheckFileCoverage(string root)
    {
        const string self = "0000000000000001";
        const string firstPeer = "0000000000000002";
        const string secondPeer = "0000000000000003";
        var folder = Directory.CreateDirectory(Path.Combine(root, "file-coverage")).FullName;
        using var store = new StorageBlockStore(Path.Combine(folder, "metadata"), Path.Combine(folder, "mount"), self, 0);
        var volume = store.Add(Directory.CreateDirectory(Path.Combine(folder, "volume")).FullName, 32 * 1024 * 1024, 0, 0);
        NodePlacement[] placements = [];
        var files = new StorageFileSystem(store, self, placements: () => placements);
        var sample = new byte[2 * StorageChunker.Maximum + 1];
        var version = await files.Write("general", "/coverage", new MemoryStream(sample), null, default);
        var parts = files.InspectBlocks(version.File, version.Id, 0);
        Require(parts.Length == 3 && parts[0].Extent.Hash == parts[1].Extent.Hash,
            "The coverage fixture must include repeated extents.");
        StorageFileCoverage Coverage() => files.InspectCoverage(version.File, version.Id);
        Require(Coverage() == new StorageFileCoverage(version.Size, 0),
            "Local coverage must include repeated logical bytes and count the local node once.");

        files.AllowPeer(firstPeer, "general", true, sync: true);
        files.AllowPeer(secondPeer, "general", true, sync: true);
        void RecordCopy(string hash, string node) => store.Metadata(index =>
        {
            var meta = new StorageMetadata(index);
            var call = new StoragePeerCall(1, self, node, "store-block", Guid.NewGuid(), 0,
                StorageMetadata.General, version.Id, [hash]);
            meta.NotePlacement(new StoragePlacementProof(new StoragePlacement(call, Guid.NewGuid()), [], []));
            return true;
        });
        RecordCopy(parts[0].Extent.Hash, firstPeer);
        Require(Coverage() == new StorageFileCoverage(version.Size, 0.5m) && Coverage().ToleratedNodeFailures == 0,
            "Only one of two unique blocks has an additional copy, even though it spans two extents.");
        placements = [new(firstPeer, self, 1)];
        Require(Coverage().Resilience == 0, "A child copy gives no additional protection when its parent holds the same block.");
        placements = [];
        RecordCopy(parts[0].Extent.Hash, secondPeer);
        Require(Coverage().Resilience == 0.5m, "Extra copies of a block cannot advance progress twice.");
        RecordCopy(parts[^1].Extent.Hash, firstPeer);
        Require(Coverage() == new StorageFileCoverage(version.Size, 1.5m) && Coverage().ToleratedNodeFailures == 1,
            "Both blocks now survive one node outage and one of the two has a third copy.");
        RecordCopy(parts[^1].Extent.Hash, secondPeer);
        foreach (var part in parts) RecordCopy(part.Extent.Hash, self);
        Require(Coverage() == new StorageFileCoverage(version.Size, 2),
            "Only two distinct remote holders and the local node can protect these blocks.");
        placements = [new(firstPeer, self, 1), new(secondPeer, firstPeer, 2)];
        Require(Coverage() == new StorageFileCoverage(version.Size, 0),
            "A parent, child and nested descendant form a single failure domain.");
        const string separateParent = "0000000000000004";
        placements = [new(firstPeer, separateParent, 1), new(secondPeer, separateParent, 2)];
        Require(Coverage() == new StorageFileCoverage(version.Size, 1),
            "Two siblings count as one remote failure domain even when their parent has no block copies.");
        placements = [];
        files.AllowPeer(secondPeer, "general", true);
        Require(Coverage() == new StorageFileCoverage(version.Size, 1) &&
            files.InspectBlocks(version.File, version.Id, 0).All(part => part.RemoteNodes.SequenceEqual([firstPeer, secondPeer])),
            "An ineligible peer must leave the resilience estimate while its receipt remains visible.");

        var cached = store.Metadata(index =>
        {
            var location = index.Locations(new StorageBlockId(StorageMetadata.General, parts[0].Extent.Hash)).Single();
            var replica = new StorageCachedReplica(location, firstPeer, version.Id);
            using var transaction = index.Begin();
            index.Cache(replica, transaction);
            transaction.Commit();
            return replica;
        });
        Require(Coverage() == new StorageFileCoverage(version.Size, 0.5m),
            "Cached bytes must count toward local coverage without increasing resilience.");
        Require(store.Evict(cached, _ => true, default) && Coverage() == new StorageFileCoverage(1, 0.5m),
            "Removing the cached block must remove both extents from local coverage.");
        files.AllowPeer(firstPeer, "general", false);
        Require(Coverage() == new StorageFileCoverage(1, null),
            "A single block with no eligible durable holder must yield unknown resilience.");
        await store.Detach(volume.Id, default, (_, _, _) => Task.CompletedTask);
        Require(Coverage() == new StorageFileCoverage(0, null), "Offline volumes must leave local coverage.");
        var empty = await files.Write("general", "/empty-coverage", new MemoryStream(), null, default);
        Require(files.InspectCoverage(empty.File, empty.Id) == new StorageFileCoverage(0, null),
            "The coefficient is unavailable when the version has no blocks.");
        Console.WriteLine("PASS: fractional coverage for unique blocks, dependency trees, eligible remote holders and cached or offline blocks.");
    }

    static async Task CheckAreaStatus(string root)
    {
        const string self = "0000000000000001";
        const string peer = "0000000000000002";
        const string readOnlyPeer = "0000000000000003";
        var folder = Directory.CreateDirectory(Path.Combine(root, "area-status")).FullName;
        using var store = new StorageBlockStore(Path.Combine(folder, "metadata"), Path.Combine(folder, "mount"), self, 0);
        var volume = store.Add(Directory.CreateDirectory(Path.Combine(folder, "volume")).FullName, 32 * 1024 * 1024, 0, 0);
        var files = new StorageFileSystem(store, self);
        var size = StorageChunker.Maximum;
        var payload = new byte[2 * size + 1];
        var general = await files.Write("general", "/data.bin", new MemoryStream(payload), null, default);
        var parts = files.InspectBlocks(general.File, general.Id, 0);
        var shared = parts[0].Extent.Hash;
        Require(parts.Length == 3 && parts[1].Extent.Hash == shared, "Expected two equal chunks and a tail.");

        files.Mkdir("general", "/protected");
        var old = await files.Write("general", "/protected/shared.bin", new MemoryStream(payload, 0, size), null, default);
        await files.Write("general", "/protected/shared.bin", new MemoryStream(), old.Id, default);
        files.SetPolicy("general", "/protected", StoragePolicy.For("protected"));
        files.Remove("general", "/protected/shared.bin", false);

        files.CreateArea("custom", "capacity");
        await files.Write("custom", "/data.bin", new MemoryStream(payload, 0, size), null, default);
        store.Put(StorageMetadata.General, "unreferenced"u8.ToArray(), default);
        var expected = new StorageAreaStatus("general", 3L * size + 1, size + 1, 2, 2);
        Require(files.AreaStatus().SequenceEqual([new("custom", size, size, 1, 0), expected, new("system", 0, 0, 0, 0)]),
            "Area totals must count retained histories, separate deduplication domains and exclude unreferenced blocks.");

        files.AllowPeer(peer, "general", true, sync: true);
        files.AllowPeer(readOnlyPeer, "general", true);
        store.Metadata(index =>
        {
            var meta = new StorageMetadata(index);
            foreach (var hash in parts.Select(part => part.Extent.Hash).Distinct())
                foreach (var node in new[] { self, peer, readOnlyPeer })
                {
                    var request = new StoragePeerCall(1, self, node, "store-block", Guid.NewGuid(), 0,
                        StorageMetadata.General, general.Id, [hash]);
                    meta.NotePlacement(new StoragePlacementProof(new StoragePlacement(request, Guid.NewGuid()), [], []));
                }
            return true;
        });
        StorageAreaStatus GeneralStatus() => files.AreaStatus().Single(area => area.Name == "general");
        Require(GeneralStatus() == expected with { UnderReplicatedBlocks = 1 },
            "The shared block must meet the highest inherited target. Ineligible receipts must not count.");
        files.AllowPeer(readOnlyPeer, "general", true, sync: true);
        Require(GeneralStatus() == expected with { UnderReplicatedBlocks = 0 },
            "Independent eligible copies must satisfy the replication targets.");

        store.Metadata(index =>
        {
            var location = index.Locations(new StorageBlockId(StorageMetadata.General, shared)).Single();
            using var transaction = index.Begin();
            index.Cache(new StorageCachedReplica(location, peer, general.Id), transaction);
            transaction.Commit();
            return true;
        });
        Require(GeneralStatus() == expected with { UnderReplicatedBlocks = 1 }, "Cached blocks must not raise durable counts.");
        await store.Detach(volume.Id, default, (_, _, _) => Task.CompletedTask);
        Require(files.AreaStatus().Single(area => area.Name == "custom").UnderReplicatedBlocks == 1,
            "Indexed blocks on an offline volume must not satisfy a replication target.");
        Console.WriteLine("PASS: per-area deduplication and replication counts for retained histories, inherited targets and eligible copies.");
    }

    static async Task CheckVolumeBalancing(string root, int unit)
    {
        var folder = Directory.CreateDirectory(Path.Combine(root, "balance")).FullName;
        var metadata = Path.Combine(folder, "metadata");
        var mount = Directory.CreateDirectory(Path.Combine(folder, "mount")).FullName;
        var first = Directory.CreateDirectory(Path.Combine(folder, "first")).FullName;
        var second = Directory.CreateDirectory(Path.Combine(folder, "second")).FullName;
        using (var store = new StorageBlockStore(metadata, mount, "balance", 0))
        {
            store.PoolReserve(0);
            var a = store.Add(first, 7 * 1024 * 1024, 0, 10);
            var b = store.Add(second, 8 * 1024 * 1024, 0, 0);
            var files = new StorageFileSystem(store, "balance");
            Require(store.BalanceMode() == "same-volume", "A fresh store did not prefer one volume per file.");
            var data = new byte[StorageChunker.Maximum + 512 * 1024];
            var original = await files.Write("general", "/whole", new MemoryStream(data), null, default);
            var packed = files.InspectBlocks(original.File, original.Id, 0);
            Require(packed.Length == 2 && packed.All(block => block.LocalVolumes.SequenceEqual([b.Id])),
                "The full file did not stay on the roomier volume.");

            data[0] = 12;
            data[^1] = 13;
            store.SetBalanceMode("most-free");
            var split = await files.Write("general", "/split", new MemoryStream(data), null, default);
            Require(files.InspectBlocks(split.File, split.Id, 0).SelectMany(block => block.LocalVolumes).SequenceEqual([a.Id, b.Id]),
                "Per-block placement did not change to the volume with more room.");
            var reused = await files.Write("general", "/reused", new MemoryStream(data), null, default);
            Require(files.InspectBlocks(reused.File, reused.Id, 0).SelectMany(block => block.LocalVolumes).SequenceEqual([a.Id, b.Id]),
                "Balancing duplicated or moved deduplicated blocks.");

            store.SetBalanceMode("same-volume");
            var bytes = new byte[StorageChunker.Minimum];
            var allocated = (bytes.Length + StorageBlockFile.HeaderSize + unit - 1L) / unit * unit;
            store.Configure(a.Id, mode: StorageVolumeMode.ReadOnly);
            store.Configure(b.Id, limit: store.Status().Volumes.Single(volume => volume.Id == b.Id).Used + 2 * allocated + unit);
            var domain = Guid.NewGuid();
            using (var placement = store.BeginFile(Stream.Null, bytes.Length * 2L))
            {
                Require(store.Put(domain, bytes, placement: placement).Volume == b.Id, "The first block was misplaced.");
                Require(store.Status().Volumes.Single(volume => volume.Id == b.Id).Reserved >= allocated,
                    "The rest of the file was not reserved.");
                Reject(() => store.Put(Guid.NewGuid(), bytes));
                bytes[0] = 255;
                Require(store.Put(domain, bytes, placement: placement).Volume == b.Id,
                    "The file could not use its own reservation.");
            }
            Require(store.Status().Volumes.Single(volume => volume.Id == b.Id).Reserved == 0,
                "Finishing an upload leaked a volume reservation.");

            var status = store.Status().Volumes.ToDictionary(volume => volume.Id);
            store.Configure(a.Id, limit: status[a.Id].Used + allocated + unit, mode: StorageVolumeMode.ReadWrite);
            store.Configure(b.Id, limit: status[b.Id].Used + 2 * allocated + unit);
            using (var input = new UnknownLength())
            using (var placement = store.BeginFile(input))
            {
                var streamed = Enumerable.Range(1, 3).Select(value =>
                {
                    bytes[0] = (byte)value;
                    return store.Put(domain, bytes, placement: placement).Volume;
                }).ToArray();
                Require(streamed.SequenceEqual([b.Id, b.Id, a.Id]),
                    "The stream did not hold its preferred volume until it ran out of room.");
            }

            status = store.Status().Volumes.ToDictionary(volume => volume.Id);
            store.Configure(a.Id, limit: status[a.Id].Used + 2 * allocated + unit);
            store.Configure(b.Id, limit: status[b.Id].Used + 2 * allocated + 2 * unit);
            using (var placement = store.BeginFile(Stream.Null, bytes.Length * 3L))
            {
                var spread = Enumerable.Range(4, 3).Select(value =>
                {
                    bytes[0] = (byte)value;
                    var result = store.Put(domain, bytes, placement: placement);
                    placement.Advance(bytes.Length);
                    return result.Volume;
                }).ToArray();
                Require(spread.SequenceEqual([b.Id, a.Id, b.Id]),
                    "A file larger than either volume did not fall back to free-space balancing.");
            }
            store.SetBalanceMode("priority");
        }
        using var restarted = new StorageBlockStore(metadata, mount, "balance", 0);
        Require(restarted.BalanceMode() == "priority", "The local balance mode was lost on restart.");
        Console.WriteLine("PASS: local volume affinity, free-space balancing, deduplication and file reservations.");
    }

    static async Task CheckAdministrativeReports(string root)
    {
        var data = Directory.CreateDirectory(Path.Combine(root, "report-data")).FullName;
        var installation = Directory.CreateDirectory(Path.Combine(root, "report-installation")).FullName;
        var volume = Directory.CreateDirectory(Path.Combine(root, "private-volume-path")).FullName;
        var frozen = false;
        using var core = new StorageControl(data, "aaaaaaaaaaaaaaaa", installationDirectory: installation, auditReadOnly: () => frozen);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var token = timeout.Token;
        var authority = StorageControl.ReadLocalAuthority(data);
        var operations = new List<(string Kind, JsonElement? Scope)>();
        Task<bool> Report(string kind, JsonElement? scope, CancellationToken cancellation)
        {
            Require(StorageControl.IsNodeReportKind(kind) && !StorageControl.IsNodeReportKind("storage-unknown"),
                "The Storage report allowlist differs from CLI mutations.");
            if (kind == "storage-area-create")
                Require(core.UseFiles(files => files.Area("reports").Id, cancellation) == scope?.GetProperty("area").GetGuid(),
                    "The Storage area was reported before local application.");
            operations.Add((kind, scope));
            if (kind == "storage-reserve") throw new IOException("Injected report persistence failure.");
            return Task.FromResult(false);
        }

        async Task<Message> Execute(string? credential, params string[] args)
        {
            using var stream = new MemoryStream();
            await core.Serve(stream, new Message(StorageControl.Request, Secret: credential,
                StoreData: JsonSerializer.SerializeToElement(args, App.Json)), token, reportOwnOperation: Report);
            stream.Position = 0;
            return await Peer.Read(stream, token) ?? throw new IOException("Storage did not return a result.");
        }

        var created = await Execute(authority, "area", "create", "reports");
        Require(created is { Error: null, Name: "coordinator-report-pending" } && operations.Single().Kind == "storage-area-create",
            "A local Storage change lost its result or pending report state.");
        var added = await Execute(authority, "volume", "add", volume);
        var volumeReport = operations.Last();
        Require(added.Error is null && volumeReport.Kind == "storage-volume-add" &&
            volumeReport.Scope?.GetProperty("volume").GetGuid() == added.StoreData?.GetProperty("id").GetGuid() &&
            volumeReport.Scope?.GetRawText().Contains("private-volume-path", StringComparison.Ordinal) == false,
            "The report missed the affected volume or disclosed its private path.");
        var reserve = await Execute(authority, "reserve", "25");
        Require(reserve is { Error: null, Name: "coordinator-report-failed" } &&
            (await Execute(authority, "reserve")).StoreData?.GetProperty("reservePercent").GetInt32() == 25,
            "A report failure masked the applied local Storage reserve.");
        const string peer = "bbbbbbbbbbbbbbbb";
        Require((await Execute(authority, "node", "admit", peer, "--area", "reports", "--sync")).Error is null &&
            operations.Last().Kind == "storage-node-admit" && operations.Last().Scope?.GetProperty("node").GetString() == peer,
            "Local Storage authorization was not reported for the granted peer.");

        var administrativeCount = operations.Count;
        Require((await Execute(authority, "mkdir", "/ordinary")).Error is null &&
            (await Execute(authority, "gc", "--dry-run")).Error is null &&
            (await Execute(null, "reserve", "10")).Error is not null &&
            (await Execute(authority, "reserve", "invalid")).Error is not null,
            "Ordinary or unauthorized Storage operations changed behavior.");
        core.ChangeAuditState(() => frozen = true);
        Require((await Execute(authority, "reserve", "10")).Error == new StorageAuditReadOnlyException().Message &&
            (await Execute(authority, "mount", "enable", "general")).Error == new StorageAuditReadOnlyException().Message &&
            (await Execute(authority, "reserve")).StoreData?.GetProperty("reservePercent").GetInt32() == 25 &&
            operations.Count == administrativeCount,
            "Read-only, rejected or ordinary Storage commands produced an administrative report.");
        Console.WriteLine("PASS: Storage reports after local application, redacts private paths and preserves results when delivery is pending or fails.");
    }

    static async Task CheckAuditFreeze(string root)
    {
        var data = Directory.CreateDirectory(Path.Combine(root, "audit-data")).FullName;
        var installation = Directory.CreateDirectory(Path.Combine(root, "audit-installation")).FullName;
        using var identity = Certificate.Load(Path.Combine(data, "node.pfx"));
        using var db = new Store(Path.Combine(data, "pnt.db"));
        var node = Certificate.Id(identity);
        var frozen = false;
        var systemAuthorized = false;
        using var core = new StorageControl(data, node, identity, installationDirectory: installation,
            auditReadOnly: () => frozen, auditSystemWrites: () => systemAuthorized);
        var authority = StorageControl.ReadLocalAuthority(data);
        var invalidAuthority = (authority[0] == 'A' ? "B" : "A") + authority[1..];
        Require(core.HasLocalAuthority(authority) && !core.HasLocalAuthority(invalidAuthority) && !core.HasLocalAuthority(null),
            "Local audit authority did not verify against the protected Storage credential.");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var token = timeout.Token;
        var network = new StorageNetwork(db, identity);
        var ftp = new FtpStorage(core, network);
        const string path = "/audit.bin";
        var published = await core.UseFilesAsync(files => files.Write("general", path, new MemoryStream([1, 2, 3]), null, token), token);
        var extra = core.UseFiles(files => files.CreateArea("audit-projects", "balanced"), token);
        core.UseFiles(files => files.SetPriority("general", path, StoragePriority.High), token);
        var checkpoint = core.CoordinatorCheckpoint(token);
        var checkpointAreas = System.Text.Json.JsonSerializer.Deserialize<StorageCoordinatorArea[]>(checkpoint, App.Json);
        Require(checkpointAreas is { Length: 2 } && checkpoint == core.CoordinatorCheckpoint(token) &&
            checkpointAreas.All(item => item.Area != StorageMetadata.SystemArea) &&
            checkpointAreas.Single(item => item.Area == StorageMetadata.General) is { Journal.Length: > 0, Priorities.Length: > 0 } &&
            checkpointAreas.Single(item => item.Area == extra.Id) is { Journal.Length: 0, Priorities.Length: 0 },
            "Coordinator checkpoint mixed areas, omitted a journal or changed across identical reads.");
        var opened = core.UseFiles(files => files.Open("general", path), token);
        using var mounted = new StorageMountedFile(core, network, "general", opened, token);
        mounted.Resize(1);
        var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var stream = new DelayedRead([], resume.Task);
        var inFlight = core.UseFilesAsync(files => files.Write("general", path, stream, published.Id, token), token);
        Require(!core.AuditReady(token), "Ready-mode Storage confirmed an audit freeze.");
        core.ChangeAuditState(() => frozen = true);
        Require(core.AuditReady(token), "Storage did not confirm its applied audit with a metadata read.");
        resume.SetResult();

        await Denied(() => inFlight);
        await Denied(() => ftp.Transfer("general", path, new MemoryStream([4]), 0, upload: true, token));
        await Denied(() => core.PublishSystem(StorageSystemWriter.Configuration, "/etc/pnt/audit/node.json", Stream.Null, token));
        DeniedSync(() => mounted.Flush());
        DeniedSync(() => ftp.Rename("general", path, "/audit-renamed.bin", token));
        DeniedSync(() => core.UseFiles(files => files.SetPriority("general", path, StoragePriority.Low), token));
        DeniedSync(() => core.UseFiles(files => files.Import(StorageMetadata.General, "untrusted", "untrusted", [], []), token));

        using var readback = new MemoryStream();
        await ftp.Transfer("general", path, readback, 0, upload: false, token);
        Require(readback.ToArray().SequenceEqual(new byte[] { 1, 2, 3 }) &&
            core.UseFiles(files => files.Open("general", path).Version.Id, token) == published.Id,
            "Audit changed the published version or blocked reading.");

        core.ChangeAuditState(() => systemAuthorized = true);
        await core.PublishSystem(StorageSystemWriter.Configuration, "/etc/pnt/audit/node.json", new MemoryStream([1]), token);
        await Denied(() => core.UseFilesAsync(files => files.Write("general", "/forbidden", Stream.Null, null, token), token));
        core.ChangeAuditState(() => frozen = false);
        await ftp.Transfer("general", path, new MemoryStream([4]), 0, upload: true, token);
        Require(core.UseFiles(files => files.Open("general", path).Version.Size, token) == 1,
            "Writes did not resume when audit ended.");
        Console.WriteLine("PASS: audit freeze across open and in-flight writes, FTPS, journal imports, and authorized system publication.");

        static async Task Denied(Func<Task> write)
        {
            try { await write(); }
            catch (StorageAuditReadOnlyException) { return; }
            throw new Exception("A write bypassed the Storage audit freeze.");
        }

        static void DeniedSync(Action write)
        {
            try { write(); }
            catch (StorageAuditReadOnlyException) { return; }
            throw new Exception("A write bypassed the Storage audit freeze.");
        }
    }

    static async Task CheckMountedWrites(StorageControl core, StorageNetwork network, CancellationToken token)
    {
        var initial = await core.UseFilesAsync(async files =>
        {
            await files.Write("general", "/editing", new MemoryStream("abcdef"u8.ToArray()), null, token);
            return files.Open("general", "/editing");
        }, token);
        using var edit = new StorageMountedFile(core, network, "general", initial, token);
        using var old = new StorageMountedFile(core, network, "general", initial, token);
        var pointer = System.Runtime.InteropServices.Marshal.AllocHGlobal(8);
        try
        {
            System.Runtime.InteropServices.Marshal.Copy("XYZ"u8.ToArray(), 0, pointer, 3);
            edit.Write(pointer, 1, 3);
            edit.Resize(5);
            edit.Write(pointer, 7, 1);
            Require(edit.Read(pointer, 0, 8) == 8, "The edit handle returned a short read.");
            var actual = new byte[8];
            System.Runtime.InteropServices.Marshal.Copy(pointer, actual, 0, 8);
            Require(actual.SequenceEqual("aXYZe\0\0X"u8.ToArray()), "A write, truncate or sparse read changed bytes outside its range.");
            core.UseFiles(files => files.Move("general", "/editing", "/renamed"), token);
            edit.Flush();
            old.Resize(1);
            RequireFailure(() => old.Flush());
            var published = core.UseFiles(files => files.Open("general", "/renamed"), token);
            Require(published.Version.File == initial.Version.File && published.Version.Size == 8, "Flushing after a rename lost the file identity.");
            var owner = core.UseFiles(files => files.Open("system", "/.pnt/local/node.json"), token);
            Require(owner.Content is { Length: > 0 }, "The owner-local record is missing.");
            Reject(() => core.UseFiles(files => files.Open("system", "/.pnt/local/node.json", includeLocal: false), token));
        }
        finally { System.Runtime.InteropServices.Marshal.FreeHGlobal(pointer); }

        static void RequireFailure(Action action)
        {
            try { action(); }
            catch (StorageWriteConflictException) { return; }
            throw new Exception("A stale writable handle replaced a concurrently published version.");
        }
    }

    static async Task CheckSystemNamespace(StorageControl core, string node, CancellationToken token)
    {
        const string config = "/etc/pnt/configuration/settings.json";
        var logPath = $"/var/logs/{node}/fixture/health.json";
        using var settings = new MemoryStream("{}"u8.ToArray());
        using var health = new MemoryStream("{\"ready\":true}"u8.ToArray());
        await core.PublishSystem(StorageSystemWriter.Configuration, config, settings, token);
        await core.PublishSystem(StorageSystemWriter.Logs, logPath, health, token);
        await Denied(() => core.PublishSystem(StorageSystemWriter.Configuration, "/etc/pnt/local/identity.pfx", Stream.Null, token));
        await Denied(() => core.PublishSystem(StorageSystemWriter.Logs, "/var/logs/another/fixture/health.json", Stream.Null, token));
        await Denied(() => core.UseFilesAsync(files => files.Write("system", config, Stream.Null, null, token), token));
        await Denied(() => core.UseFilesAsync(files => files.Write("system", "/tmp/fixture", Stream.Null, null, token), token));

        core.UseFiles(files =>
        {
            foreach (var path in new[] { "/etc/pnt", "/bin/pnt", "/var/logs", "/var/dist", "/var/www", "/mnt", "/tmp" })
                Require(files.Stat("system", path).Entry.Directory, $"The fixed system directory {path} is missing.");
            Require(files.Open("system", config).Version.Size == 2 && files.Open("system", logPath).Version.Size > 2,
                "Scoped subsystem publication was not visible in system.");
            var mount = files.Stat("system", "/mnt");
            Require(files.List(mount.Entry.Id).Any(item => item.Entry.Name == "system" && !item.Entry.Directory),
                "A WinFsp-style traversal would expand the system mount descriptor.");
            Require(files.Read(files.Open("system", "/mnt/system"), 0, null, token).Single().Span.SequenceEqual("{\"area\":\"system\",\"path\":\"/\"}"u8),
                "The self-mount descriptor does not identify the canonical system root.");
            Reject(() => files.List("system", "/mnt/system/mnt"));
            Require(files.Open("system", "/mnt/general/renamed").Version.Id == files.Open("general", "/renamed").Version.Id,
                "The area mount did not serve the target version.");
            var startup = files.Open("system", "/var/logs/local/startup.log");
            Require(startup.LocalFile is not null && files.Read(startup, 8, 7, token).Single().Span.SequenceEqual("failure"u8),
                "Startup diagnostics did not read from the local file range.");
            Require(files.List("system", "/var/logs", includeLocal: false).All(item => item.Entry.Name != "local"),
                "FTPS-style listing exposed local diagnostics.");
            Reject(() => files.Open("system", "/var/logs/local/startup.log", includeLocal: false));
            return true;
        }, token);
        Console.WriteLine("PASS: system namespace, scoped publication, finite mount views and protected local projections.");

        static async Task Denied(Func<Task<StorageVersion>> write)
        {
            try { await write(); }
            catch (UnauthorizedAccessException) { return; }
            throw new Exception("An unauthorized system write succeeded.");
        }
    }

    static async Task CheckWebAdministration(string root)
    {
        const string self = "0000000000000001";
        const string peer = "0000000000000002";
        var folder = Directory.CreateDirectory(Path.Combine(root, "web-administration")).FullName;
        var frozen = false;
        using var storage = new StorageControl(folder, self, installationDirectory: folder, auditReadOnly: () => frozen);
        Task<JsonElement?> Mutate(WebStorageMutation command) =>
            storage.ApplyWebStorage(JsonSerializer.SerializeToElement(command, App.Json), null, default);
        JsonElement Read(WebStorageRead request) => storage.ReadWebStorage(request, default);
        async Task RejectMutation(WebStorageMutation request)
        {
            try { await Mutate(request); }
            catch (Exception error) when (error is IOException or ArgumentException or UnauthorizedAccessException) { return; }
            throw new Exception("Invalid Web Storage mutation unexpectedly succeeded.");
        }

        var created = (await Mutate(new("area-create", Name: "projects", Policy: "balanced", Minimum: 1, Target: 3)))!
            .Value.Deserialize<StorageArea>(App.Json)!;
        var detail = Read(new("area", Area: created.Id)).Deserialize<WebStorageArea>(App.Json)!;
        Require(detail.CanRemove && detail.Policy == "balanced" && detail.Target == 3,
            "ACP area creation omitted the custom policy or empty-area state.");
        await Mutate(new("member-admit", Area: created.Id, Member: peer));
        Require(Read(new("area", Area: created.Id)).GetProperty("members").EnumerateArray()
            .Select(member => member.GetString()).SequenceEqual([self, peer]), "ACP area detail omitted membership.");
        await Mutate(new("member-revoke", Area: created.Id, Member: peer));
        await RejectMutation(new("area-remove", Area: StorageMetadata.General));
        await RejectMutation(new("area-policy", Area: StorageMetadata.SystemArea, Policy: "capacity"));

        var secondary = Directory.CreateDirectory(Path.Combine(folder, "secondary")).FullName;
        var volume = (await Mutate(new("volume-add", Path: secondary, Limit: 10_000_000,
            Priority: 5)))!.Value.Deserialize<StorageVolume>(App.Json)!;
        await Mutate(new("balance", Mode: "priority"));
        await Mutate(new("volume-change", Volume: volume.Id, Limit: 0, Priority: 8));
        var volumes = Read(new("volumes"));
        var reported = volumes.GetProperty("volumes").EnumerateArray().Single(item => item.GetProperty("id").GetGuid() == volume.Id);
        Require(volumes.GetProperty("balance").GetString() == "priority" && reported.GetProperty("limit").GetInt64() == long.MaxValue &&
            reported.GetProperty("priority").GetInt32() == 8 && reported.GetProperty("state").GetString() == "read-write",
            "ACP volume configuration differs from core volume state.");
        await RejectMutation(new("volume-change", Volume: volume.Id, Mode: "offline", Reserve: 1));

        var first = await storage.UseFilesAsync(async files =>
        {
            files.Mkdir("projects", "/reports");
            var version = await files.Write("projects", "/reports/data.bin", new MemoryStream([1, 2, 3]), null, default);
            await files.Write("projects", "/second.bin", new MemoryStream([4, 5, 6]), null, default);
            await files.Write("general", "/third.bin", new MemoryStream([1, 2, 3]), null, default);
            return files.InspectBlocks(version.File, version.Id, 0).Single().Extent.Hash;
        }, default);
        var page = Read(new("blocks", Area: created.Id, Volume: volume.Id, Limit: 1)).Deserialize<WebStorageBlocks>(App.Json)!;
        var next = Read(new("blocks", Area: created.Id, Volume: volume.Id, After: page.Next, Limit: 1))
            .Deserialize<WebStorageBlocks>(App.Json)!;
        Require(page.Items is [{ Volumes: [var found] }] && found == volume.Id && page.Next is not null &&
            next.Items.Length == 1 && next.Items[0].Hash != page.Items[0].Hash && next.Next is null,
            "ACP volume inventory did not paginate unique blocks in the selected area.");
        var block = Read(new("block", Area: created.Id, Hash: first));
        Require(block.GetProperty("files")[0].GetProperty("path").GetString() == "/reports/data.bin" &&
            block.GetProperty("size").GetInt32() == 3 && block.GetProperty("volumes").GetArrayLength() == 1,
            "ACP block detail did not resolve the kernel's file reference and volume.");
        Reject(() => Read(new("blocks", After: "bad cursor")));
        await RejectMutation(new("area-remove", Area: created.Id));
        frozen = true;
        Require(Read(new("areas")).GetArrayLength() == 3, "ACP reads were incorrectly disabled by the local Storage audit.");
        await RejectMutation(new("balance", Mode: "most-free"));
        Console.WriteLine("PASS: ACP Storage administration, area guards and paginated physical block placement.");
    }

    static async Task CheckTrash(string root)
    {
        var path = Directory.CreateDirectory(Path.Combine(root, "trash")).FullName;
        using var firstKey = Certificate.Load(Path.Combine(path, "first.pfx"));
        using var secondKey = Certificate.Load(Path.Combine(path, "second.pfx"));
        var firstNode = Certificate.Id(firstKey);
        var secondNode = Certificate.Id(secondKey);
        using var sourceBlocks = new StorageBlockStore(Path.Combine(path, "first"), Path.Combine(path, "first-mount"), firstNode, 0);
        using var receiverBlocks = new StorageBlockStore(Path.Combine(path, "second"), Path.Combine(path, "second-mount"), secondNode, 0);
        sourceBlocks.Add(Directory.CreateDirectory(Path.Combine(path, "blocks")).FullName, 8 * 1024 * 1024, 0, 0);
        var first = new StorageFileSystem(sourceBlocks, firstNode, firstKey);
        var second = new StorageFileSystem(receiverBlocks, secondNode, secondKey);
        first.AllowPeer(secondNode, "general", allowed: true, sync: true);
        second.AllowPeer(firstNode, "general", allowed: true, sync: true);
        const string folder = "/Project";
        const string file = "/Project/Report.txt";
        const string sid = "S-1-5-21-10-20-30-1001";
        var area = StorageMetadata.General;
        first.Mkdir("general", folder);
        var previous = await first.Write("general", file, new MemoryStream([1]), null, default);
        var latest = await first.Write("general", file, new MemoryStream([2, 3]), previous.Id, default);
        var trash = first.MoveToTrash("general", folder, true, windowsOwner: sid, windowsName: "$Rabc");
        Require(trash.Path == folder && trash.Size == 2 && trash.Directory && first.ListWindowsTrash("general", sid).Single() == trash,
            "A removed directory did not keep its original name, size and Windows owner.");
        Reject(() => first.Stat("general", file));
        Reject(() => first.Mkdir("general", "/$Recycle.Bin"));
        Require(first.TrashChildren("general", trash.Id).Single().Entry.Name == "Report.txt" &&
            first.Read(first.OpenTrash("general", trash.Id, "report.txt"), 0, null, default).Single().Span.SequenceEqual(new byte[] { 2, 3 }),
            "The archived file could not be found or read.");

        var stream = first.Streams(area, secondNode).Single() with { Sequence = 0 };
        var firstPage = first.JournalPage(area, secondNode, stream).Records;
        var rootEvent = firstPage.Single(operation => operation.Trash?.Change.Item is not null);
        var forged = rootEvent with { Trash = rootEvent.Trash! with { Change = rootEvent.Trash.Change with { Id = Guid.NewGuid() } } };
        Require(StorageJournal.VerifyTrash(rootEvent, firstKey.RawData) && !StorageJournal.VerifyTrash(forged, firstKey.RawData),
            "The basket payload was not bound to its author's journal signature.");
        second.Import(area, firstNode, firstNode, firstPage[..^1], firstKey.RawData);
        Require(second.ListTrash("general").Length == 0, "A folder appeared before its complete basket record.");
        second.Import(area, firstNode, firstNode, [firstPage[^1]], firstKey.RawData);
        Require(second.ListTrash("general").Single() == trash && second.ListWindowsTrash("general", sid).Length == 0,
            "Cluster metadata was missing or exposed in a Windows profile on another node.");

        second.Mkdir("general", folder);
        Reject(() => second.RestoreTrash("general", trash.Id));
        Require(second.ListTrash("general").Single() == trash, "A failed restore dropped the basket entry.");
        second.RestoreTrash("general", trash.Id, "/Recovered");
        var receiverPage = second.JournalPage(area, firstNode,
            second.Streams(area, firstNode).Single(value => value.Author == secondNode) with { Sequence = 0 });
        first.Import(area, secondNode, secondNode, receiverPage.Records, secondKey.RawData);
        Require(first.ListTrash("general").Length == 0 && second.ListTrash("general").Length == 0 &&
            first.Versions("general", "/Recovered/Report.txt", false).Any(version => version.Id == previous.Id) &&
            first.Open("general", "/Recovered/Report.txt").Version.Parents.SequenceEqual([latest.Id]),
            "Restoring on a replica failed to preserve version history or propagate basket removal.");
        Require(first.UniqueBytes() == 3, "A restore allocated duplicate block contents.");

        first.Remove("general", "/Recovered/Report.txt", false);
        first.PurgeTrash("general", first.ListTrash("general").Single().Id);
        first.Remove("general", "/Recovered", false);
        Require(first.EmptyTrash("general") == 1 && first.EmptyTrash("general") == 0, "Empty Trash was not idempotent.");
        Require(first.Versions("general", "/Recovered/Report.txt", true).Any(version => version.Id == latest.Id),
            "Empty Trash removed retained historical versions.");
        Console.WriteLine("PASS: area trash, signed metadata, recursive restore, version history and cleanup.");
    }

    static async Task CheckDistributionConflicts(StorageBlockStore blocks)
    {
        var files = new StorageFileSystem(blocks, "fixture");
        byte[] artifact = [81, 14, 25, 37];
        byte[] conflicting = [82, 14, 25, 37];
        var component = new CachedComponent("pnt-release-" + new string('c', 40) + "-linux-x64-debian13",
            Convert.ToHexStringLower(SHA256.HashData(artifact)), artifact.Length, "fixture", [], []);
        var path = StorageFileSystem.DistributionPath(component);
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var first = new DelayedRead(artifact, gate.Task);
        using var second = new DelayedRead(artifact, gate.Task);
        var firstWrite = files.StoreBootstrapComponent(path, component, first, default);
        var secondWrite = files.StoreBootstrapComponent(path, component, second, default);
        gate.SetResult();
        var versions = await Task.WhenAll(firstWrite, secondWrite);
        Require(files.Stat("system", path).Heads.Length == 2, "Fixture did not produce two distribution heads.");
        Reject(() => files.Open("system", path));
        var entry = files.Distribution(component.Name, component.Sha256)!;
        Require((await Copy()).SequenceEqual(artifact), "Identical heads blocked the signed distribution download.");

        var alternate = component with { Sha256 = Convert.ToHexStringLower(SHA256.HashData(conflicting)) };
        using var alternateInput = new MemoryStream(conflicting);
        var unrelated = await files.StoreBootstrapComponent(StorageFileSystem.DistributionPath(alternate), alternate, alternateInput, default);
        PublishConflictingVersion([]);
        Require((await Copy()).SequenceEqual(artifact), "A same-sized head was used in place of the signed distribution.");
        using var repeat = new MemoryStream(artifact);
        await files.StoreDistribution(component, repeat, default);
        using var wrong = new MemoryStream(conflicting);
        Reject(() => files.StoreDistribution(component, wrong, default).GetAwaiter().GetResult());
        Require(files.Stat("system", path).Heads.Length == 3, "Reusing a verified component changed the existing branches.");

        // Journal replay may have installed the versions without a local distribution catalog entry.
        blocks.Metadata(index =>
        {
            using var command = index.Command("DELETE FROM vfs_distribution WHERE name=$name", ("$name", component.Name));
            return command.ExecuteNonQuery();
        });
        using var imported = new MemoryStream(artifact);
        Require(await files.StoreDistribution(component, imported, default) &&
            files.Distribution(component.Name, component.Sha256) is not null && files.Stat("system", path).Heads.Length == 3,
            "A verified replica could not be registered without modifying the branches.");

        PublishConflictingVersion(versions.Select(version => version.Id).ToArray());
        var bytesWritten = 0;
        Reject(() => files.CopyDistribution(entry, (part, _) => { bytesWritten += part.Length; return Task.CompletedTask; }, default)
            .GetAwaiter().GetResult());
        Require(bytesWritten == 0 && files.Stat("system", path).Heads.Length == 2 && files.Versions("system", path, false).Length == 4,
            "An unverified distribution was emitted or retained versions were removed.");

        var simultaneous = component with { Name = "pnt-release-" + new string('c', 40) + "-win-x64" };
        var publishGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var firstUpload = new DelayedRead(artifact, publishGate.Task);
        using var secondUpload = new DelayedRead(artifact, publishGate.Task);
        var firstPublication = files.StoreDistribution(simultaneous, firstUpload, default);
        var secondPublication = files.StoreDistribution(simultaneous, secondUpload, default);
        publishGate.SetResult();
        var publications = await Task.WhenAll(firstPublication, secondPublication);
        Require(publications.Count(added => added) == 1 &&
            files.Stat("system", StorageFileSystem.DistributionPath(simultaneous)).Heads.Length == 1,
            "Concurrent uploads published duplicate distribution versions.");
        Console.WriteLine("PASS: signed distribution survives equal or divergent heads, rejects unrelated bytes and preserves version history.");

        void PublishConflictingVersion(Guid[] parents) => blocks.Metadata(index =>
        {
            using var transaction = index.Begin();
            var meta = new StorageMetadata(index, transaction);
            var version = meta.PublishCopy(meta.Entry(versions[0].File), unrelated, "fixture", parents);
            transaction.Commit();
            return version;
        });

        async Task<byte[]> Copy()
        {
            using var bytes = new MemoryStream();
            await files.CopyDistribution(entry, (part, token) => bytes.WriteAsync(part, token).AsTask(), default);
            return bytes.ToArray();
        }
    }

    static async Task CheckFileSystem(StorageBlockStore blocks)
    {
        var files = new StorageFileSystem(blocks, "fixture");
        Require(files.Areas().Select(area => area.Name).SequenceEqual(["general", "system"]), "Built-in areas are missing.");
        Reject(() => files.RemoveArea("general"));
        Reject(() => files.Mkdir("system", "/unauthorized"));
        Reject(() => files.Mkdir("general", "/AUX.txt"));
        var area = files.CreateArea("Projects", "balanced");
        Require(files.Area("projects").Id == area.Id, "Area lookup lost portable casing.");
        files.Mkdir("projects", "/Reports");
        files.Mkdir("projects", "/Reports/2026");
        Reject(() => files.Move("projects", "/Reports", "/Reports/2026/loop"));
        Reject(() => files.Remove("projects", "/Reports", false));
        const string path = "/reports/2026/Original.bin";
        var payload = new byte[StorageChunker.Maximum + 128];
        payload[^1] = 99;
        using var input = new MemoryStream(payload);
        var original = await files.Write("projects", path, input, null, default);
        files.SetPolicy("projects", "/Reports", StoragePolicy.For("strict", 3));
        Require(files.Policy("projects", path) is { Mode: "strict", Minimum: 3, Target: 3 }, "Directory policy was not inherited.");
        try
        {
            await files.Write("projects", path, new MemoryStream([48]), original.Id, default);
            throw new Exception("The strict placement minimum was bypassed.");
        }
        catch (IOException) { }
        Require(files.Open("projects", path).Version.Id == original.Id, "Unconfirmed write changed the visible version.");
        Reject(() => files.SetPolicy("system", "/", StoragePolicy.For("capacity")));
        Require(files.SetPolicy("projects", "/Reports", null) is { Mode: "balanced", Minimum: 1, Target: 2 },
            "Clearing the override did not restore the area policy.");
        var pinned = files.Open("projects", path);
        Require(Read(pinned, StorageChunker.Maximum - 3, 131).SequenceEqual(payload[^131..]), "Range read crossed the wrong block boundary.");
        using var broken = new BrokenRead();
        try
        {
            await files.Write("projects", path, broken, original.Id, default);
            throw new Exception("Interrupted upload published a version.");
        }
        catch (IOException) { }
        Require(files.Open("projects", path).Version.Id == original.Id, "An interrupted write hid the published version.");

        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var first = new DelayedRead([3, 4, 5], release.Task);
        using var second = new DelayedRead([8, 9], release.Task);
        var a = files.Write("projects", path, first, original.Id, default);
        var b = files.Write("projects", path, second, original.Id, default);
        release.SetResult();
        var concurrent = await Task.WhenAll(a, b);
        Require(files.Stat("projects", path).Heads.Length == 2 && concurrent.All(version => version.Parents.SequenceEqual([original.Id])),
            "Concurrent file versions were collapsed.");
        Require(files.ReviewConflicts().Files.Single(file => file.File == original.File) is
            { Kind: "divergent-versions", HeadCount: 2, SameContent: false }, "Different concurrent contents were not identified.");
        const string equalFile = "/Reports/Equal.bin";
        var equalBase = await files.Write("projects", equalFile, new MemoryStream([1]), null, default);
        var equalFirst = await files.Write("projects", equalFile, new MemoryStream([8, 5, 8]), equalBase.Id, default);
        var equalOther = await files.Write("projects", equalFile, new MemoryStream([8, 5, 8]), equalBase.Id, default);
        Require(equalFirst.Hash != equalOther.Hash && files.ReviewConflicts().Files.Single(file => file.File == equalBase.File) is
            { HeadCount: 2, SameContent: true }, "Equivalent bytes with distinct signed manifests were mistaken for different contents.");
        var beforeMergeBytes = files.UniqueBytes();
        var equalMerge = files.Resolve("projects", equalFile, null, default);
        Require(equalMerge.Parents.SequenceEqual(new[] { equalFirst.Id, equalOther.Id }.Order()) &&
            Read(files.Open("projects", equalFile)).SequenceEqual(new byte[] { 8, 5, 8 }) &&
            files.UniqueBytes() == beforeMergeBytes && files.Versions("projects", equalFile, false).Length == 4,
            "Equal-content resolution rewrote data or lost earlier versions.");
        Reject(() => files.Open("projects", path));
        Reject(() => files.Resolve("projects", path, null, default));
        Require(Read(pinned, payload.Length - 1, 1).SequenceEqual(new byte[] { 99 }), "Pinned version changed after publishing newer data.");
        var resolved = files.Resolve("projects", path, concurrent[0].Id, default);
        Require(resolved.Parents.Length == 2 && Read(files.Open("projects", path)).SequenceEqual(new byte[] { 3, 4, 5 }),
            "Explicit resolution did not preserve the history.");
        var moved = files.Move("projects", path, "/Reports/2026/Renamed.bin");
        Require(moved.Id == original.File, "Rename changed the file ID.");
        files.Copy("projects", "/Reports/2026/Renamed.bin", "/Reports/copy.bin", null, default);
        files.Remove("projects", "/Reports/2026", true);
        Require(files.Versions("projects", "/Reports/2026/Renamed.bin", true).Length == 4, "Deletion lost retained versions.");
        files.Restore("projects", original.Id, "/Reports/restored.bin", default);
        Require(Read(files.Open("projects", "/Reports/restored.bin"), payload.Length - 1, 1).SequenceEqual(new byte[] { 99 }),
            "Restore did not reuse the checked blocks.");
        Reject(() => files.RemoveArea("projects"));
        Require(new StorageFileSystem(blocks, "fixture").Stat("projects", "/Reports/restored.bin").Heads.Length == 1,
            "Re-opening the VFS did not preserve published metadata.");
        Console.WriteLine("PASS: Storage areas, portable names, immutable manifests, range reads, conflicting heads, rename, tombstones and restore");

        byte[] Read(StorageRead read, long offset = 0, long? length = null)
        {
            using var output = new MemoryStream();
            foreach (var part in files.Read(read, offset, length, default)) output.Write(part.Span);
            return output.ToArray();
        }
    }
}
