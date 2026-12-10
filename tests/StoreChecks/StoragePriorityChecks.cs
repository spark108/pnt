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
        var senderNode = new Node(senderId, "sender", "192.0.2.10", Certificate.Fingerprint(senderIdentity), App.Now);
        var area = StorageMetadata.General;
        var senderStore = Path.Combine(root, "sender-meta");
        var senderMount = Path.Combine(root, "sender-mount");
        var original = "kept in a historical version"u8.ToArray();

        using var recipientBlocks = new StorageBlockStore(Path.Combine(root, "receiver-meta"), Path.Combine(root, "receiver-mount"), receiverId, 0);
        var recipient = new StorageFileSystem(recipientBlocks, receiverId, receiverIdentity);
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

    static void Require(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }
}
