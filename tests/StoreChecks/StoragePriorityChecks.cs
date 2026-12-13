using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Pnt;

static class StoragePriorityChecks
{
    internal static async Task Run(string directory)
    {
        using var disk = StorageDisk.Open(directory);
        if (!disk.SupportsBlocks) return;

        var root = Directory.CreateDirectory(Path.Combine(directory, "priority-fixture")).FullName;
        using var senderIdentity = Certificate.Load(Path.Combine(root, "sender.pfx"));
        using var receiverIdentity = Certificate.Load(Path.Combine(root, "receiver.pfx"));
        var senderId = Certificate.Id(senderIdentity);
        var receiverId = Certificate.Id(receiverIdentity);
        CheckUpdateGrant(root, senderIdentity, receiverIdentity);
        var senderNode = new Node(senderId, "sender", "192.0.2.10", Certificate.Fingerprint(senderIdentity), App.Now);
        var area = StorageMetadata.General;
        var senderStore = Path.Combine(root, "sender-meta");
        var senderMount = Path.Combine(root, "sender-mount");
        var original = "kept in a historical version"u8.ToArray();

        using var recipientBlocks = new StorageBlockStore(Path.Combine(root, "receiver-meta"), Path.Combine(root, "receiver-mount"), receiverId, 0);
        var audited = false;
        var recipient = new StorageFileSystem(recipientBlocks, receiverId, receiverIdentity, auditReadOnly: () => audited);
        recipient.AllowPeer(senderId, "general", allowed: true, sync: true);
        Guid existingFile;
        using (var senderBlocks = new StorageBlockStore(senderStore, senderMount, senderId, 0))
        {
            var data = Directory.CreateDirectory(Path.Combine(root, "volume")).FullName;
            senderBlocks.Add(data, 16 * 1024 * 1024, 0, 0);
            var sender = new StorageFileSystem(senderBlocks, senderId, senderIdentity);
            sender.AllowPeer(receiverId, "general", allowed: true, sync: true);

            sender.Mkdir("general", "/project");
            var first = await Write(sender, "/project/first.txt", original);
            existingFile = first.File;
            sender.SetPriority("general", "/project", StoragePriority.High);
            Require(sender.Priority("general", "/project/first.txt") == StoragePriority.Medium,
                "Changing a directory altered a previously created entry.");

            sender.Mkdir("general", "/project/folder");
            var historical = await Write(sender, "/project/folder/second.txt", original);
            sender.Move("general", "/project/folder/second.txt", "/moved.txt");
            Require(sender.Priority(area, historical.File) == StoragePriority.High,
                "Moving a file discarded its creation priority.");
            sender.Move("general", "/project/folder", "/folder");
            var inherited = await Write(sender, "/folder/new.txt", "folder keeps its copied priority"u8.ToArray());
            Require(sender.Priority(area, inherited.File) == StoragePriority.High,
                "The moved directory lost its creation priority for future children.");

            await Write(sender, "/moved.txt", "newer contents"u8.ToArray());
            Require(sender.BlockPriority(StorageBlockFile.Identify(area, original)) == StoragePriority.High,
                "A high-priority historical version failed to protect a deduplicated block.");
            var transferBytes = "update-only relocation proof fixture"u8.ToArray();
            var transferVersion = await Write(sender, "/transfer.txt", transferBytes);
            sender.SetPriority("general", "/transfer.txt", StoragePriority.Low);
            sender.Mkdir("general", "/project/branch");
            sender.Mkdir("general", "/project/branch/leaf");
            var nested = await Write(sender, "/project/branch/leaf/nested.txt", "nested priority"u8.ToArray());
            sender.SetPriority("general", "/project/branch", StoragePriority.Low);
            sender.SetPriority("general", "/project/branch/leaf/nested.txt", StoragePriority.Low);
            sender.SetPriority("general", "/project/first.txt", StoragePriority.Low);
            var plainStreams = sender.Streams(area, receiverId);
            sender.SetPriority("general", "/project", StoragePriority.High, recursive: true);
            Require(sender.Priority(area, first.File) == StoragePriority.High && sender.Priority(area, nested.File) == StoragePriority.High &&
                sender.Priority("general", "/project/branch") == StoragePriority.High,
                "Recursive priority failed to replace explicit priorities in nested directories and files.");
            Require(sender.Streams(area, receiverId).SequenceEqual(plainStreams), "Priorities advanced the legacy file journal.");

            // A separate timeline can be received before the legacy stream that creates the entries.
            foreach (var cursor in sender.PriorityStreams(area, receiverId))
            {
                var page = sender.PriorityPage(area, receiverId, cursor with { Sequence = 0 });
                Require(page.Certificate is not null && page.Records.All(record => record.Verify(senderNode, page.Certificate)),
                    "Priority records could not be verified with the sender identity.");
                var authentic = page.Records[0];
                var changed = authentic with { Change = authentic.Change with { Priority = StoragePriority.System } };
                Require(!changed.Verify(senderNode, page.Certificate!), "A modified priority verified against the original proof.");
                recipient.ImportPriorities(area, senderId, senderId, page.Records, page.Certificate!);
                Require(recipient.ImportPriorities(area, senderId, senderId, page.Records, page.Certificate!) == 0,
                    "An already synced priority page was applied again.");
            }
            foreach (var cursor in plainStreams)
            {
                var sequence = 0L;
                while (sequence < cursor.Sequence)
                {
                    var page = sender.JournalPage(area, receiverId, cursor with { Sequence = sequence });
                    Require(page.Records.Length != 0, "The legacy file journal lost entries during priority changes.");
                    recipient.Import(area, senderId, senderId, page.Records, page.Keys[senderId]);
                    sequence = page.Records[^1].Change.Cursor.Sequence;
                }
            }
            Require(recipient.Priority("general", "/project/first.txt") == StoragePriority.High &&
                recipient.Priority("general", "/moved.txt") == StoragePriority.High,
                "Priority records arriving before file metadata were lost.");

            var block = StorageBlockFile.Identify(area, transferBytes);
            var recipientVolume = recipientBlocks.Add(Directory.CreateDirectory(Path.Combine(root, "receiver-volume")).FullName,
                16 * 1024 * 1024, 0, 0);
            Reject(() => recipient.AcceptUpdatePlacement(senderId, area, transferVersion.Id, transferBytes, () => true, default),
                "Update relocation accepted data outside audit.");
            audited = true;
            Reject(() => recipient.AcceptUpdatePlacement(senderId, area, transferVersion.Id, transferBytes, () => false, default),
                "Update relocation accepted data without a grant.");
            Reject(() => recipient.AcceptUpdatePlacement(senderId, area, Guid.NewGuid(), transferBytes, () => true, default),
                "Update relocation accepted an unrelated manifest.");
            Reject(() => recipient.AcceptUpdatePlacement(senderId, area, historical.Id, original, () => true, default),
                "Update relocation accepted a high-priority historical block without a fresh-copy requirement.");
            Require(recipientBlocks.ReclaimLocations("different filesystem").Length == 0, "A reclaimer selected another filesystem.");
            var relocated = recipient.AcceptUpdatePlacement(senderId, area, transferVersion.Id, transferBytes, () => true, default);
            Require(relocated.Block == block && relocated.Volume == recipientVolume.Id && recipientBlocks.IsPlacementPinned(block) &&
                recipientBlocks.Read(block).SequenceEqual(transferBytes) &&
                recipientBlocks.ReclaimLocations(recipientVolume.Disk).All(location => location.Block != block),
                "Update relocation did not pin and protect the verified received copy.");
            var high = recipient.AcceptUpdatePlacement(senderId, area, historical.Id, original, () => true, default, fresh: true);
            Require(!high.Reused && recipientBlocks.IsPlacementPinned(high.Block), "Single High block was not durably relocated.");
            Reject(() => recipient.AcceptUpdatePlacement(senderId, area, historical.Id, original, () => true, default, fresh: true),
                "High relocation reused an existing durable copy.");
        }
        using var reopened = new StorageBlockStore(senderStore, senderMount, senderId, 0);
        var restarted = new StorageFileSystem(reopened, senderId, senderIdentity);
        Require(restarted.Priority(area, existingFile) == StoragePriority.High, "Priority did not survive a restart.");
        Console.WriteLine("PASS: creation-only Storage priorities, moves, recursive replacement, historical block protection and signed independent sync.");
    }

    static async Task<StorageVersion> Write(StorageFileSystem files, string path, byte[] content)
    {
        using var input = new MemoryStream(content);
        return await files.Write("general", path, input, null, default);
    }

    static void CheckUpdateGrant(string root, X509Certificate2 signer, X509Certificate2 receiver)
    {
        var coordinator = Certificate.Id(signer);
        var destination = Certificate.Id(receiver);
        var cluster = new string('a', 32);
        var release = new string('b', 40);
        using var leader = new Store(Path.Combine(root, "relocation-leader.db"));
        using var follower = new Store(Path.Combine(root, "relocation-follower.db"));
        foreach (var (store, own) in new[] { (leader, coordinator), (follower, destination) })
        {
            store.Set("cluster", cluster);
            store.Set("self", own);
            store.Put(new Node(coordinator, "source", "192.0.2.1", Certificate.Fingerprint(signer), App.Now));
            store.Put(new Node(destination, "destination", "192.0.2.2", Certificate.Fingerprint(receiver), App.Now));
        }
        var initial = CoordinatorState.Bootstrap(leader, signer, release);
        CoordinatorState.Activate(leader);
        CoordinatorState.Import(follower, initial, coordinator);
        CoordinatorState.Activate(follower);
        var ready = CoordinatorState.Complete(leader, signer, initial.Configuration.Revision);
        Require(CoordinatorState.Accept(follower, ready), "Update storage fixture could not adopt coordinator authority.");
        var command = new CoordinatorRolloutCommand(Guid.NewGuid(), cluster, ready.Configuration.Revision, coordinator,
            coordinator, Guid.NewGuid(), App.Now, "prepare-space", release, "linux-x64-debian13", new string('c', 64),
            SpaceUntil: App.Now + 60_000);
        var envelope = new SignedCoordinatorRolloutCommand(command, signer.RawData,
            CoordinatorMigration.Sign(CoordinatorRolloutRuntime.CommandData(command), signer));
        var network = new StorageNetwork(follower, receiver);
        Require(!network.CanUseUpdateGrant(envelope, coordinator), "An unaudited destination accepted relocation.");
        var audit = new LocalCoordinatorRollout(command.Operation, command.Generation, command.Revision, release,
            "win-x64", new string('d', 64), release, "audit-update", Restricted: true, Prepared: true);
        follower.WriteCoordinatorRolloutNode("coordinator:local-rollout", JsonSerializer.Serialize(audit, App.Json));
        Require(network.CanUseUpdateGrant(envelope, coordinator) && !network.CanUseUpdateGrant(envelope, destination) &&
            !network.CanUseUpdateGrant(envelope with { Signature = new byte[envelope.Signature.Length] }, coordinator),
            "An authentic grant failed or a changed sender or signature was accepted.");
    }

    static void Require(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }

    static void Reject(Action action, string message)
    {
        try { action(); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { return; }
        throw new Exception(message);
    }
}
