namespace Pnt;

static class UpdateTempFilesChecks
{
    internal static void Run(string directory)
    {
        var root = Path.Combine(directory, "cleanup");
        Directory.CreateDirectory(root);
        StorageDisk.ProtectDirectory(root);
        var archive = new string('a', 64) + ".blob";
        DirectoryInfo Scratch(string suffix)
        {
            var workspace = Directory.CreateDirectory(Path.Combine(root, "pnt-distribution-" + suffix));
            StorageDisk.ProtectDirectory(workspace.FullName);
            File.WriteAllBytes(Path.Combine(workspace.FullName, archive), [1, 2, 3]);
            return workspace;
        }

        using var active = new UpdateTempFiles.Workspace(root);
        var activeArchive = Path.Combine(active.FullName, archive);
        File.WriteAllBytes(activeArchive, [1, 2, 3]);
        var abandoned = Scratch("oldTmp");
        File.Create(Path.Combine(abandoned.FullName, ".pnt-lease")).Dispose();
        var legacy = Scratch("legacy");
        var release = Directory.CreateDirectory(Path.Combine(root, "pnt-release-oldKit"));
        StorageDisk.ProtectDirectory(release.FullName);
        File.WriteAllBytes(Path.Combine(release.FullName, "release.tar.gz"), [1, 2, 3]);
        var build = Directory.CreateDirectory(Path.Combine(root, "pnt-rollout-build-newKit"));
        StorageDisk.ProtectDirectory(build.FullName);
        build.CreateSubdirectory("source");
        File.WriteAllBytes(Path.Combine(build.FullName, "kit.tar.gz"), [1, 2, 3]);
        var cutoff = DateTime.UtcNow.AddMinutes(1);
        var unknown = Scratch("unknwn");
        File.WriteAllText(Path.Combine(unknown.FullName, "unrelated"), "preserve");
        var alternative = Path.Combine(root, "pnt-package");
        Directory.CreateDirectory(alternative);
        File.WriteAllText(Path.Combine(alternative, archive), "preserve");

        var reclaimed = UpdateTempFiles.CleanWorkspaceParent(root);
        if (reclaimed != 3 || Directory.Exists(abandoned.FullName) || !Directory.Exists(legacy.FullName) || !File.Exists(activeArchive))
            throw new Exception("Update cleanup removed a recently created archive or missed an abandoned lease.");
        reclaimed = UpdateTempFiles.CleanWorkspaces(root, cutoff, CancellationToken.None);
        if (reclaimed != 6 || Directory.Exists(legacy.FullName) || Directory.Exists(release.FullName) || !File.Exists(activeArchive) ||
            !File.Exists(Path.Combine(build.FullName, "kit.tar.gz")) ||
            !File.Exists(Path.Combine(unknown.FullName, archive)) || !File.Exists(Path.Combine(alternative, archive)))
            throw new Exception("Update cleanup removed live or unrelated data or missed a recognized legacy workspace.");
        active.Dispose();
        if (Directory.Exists(active.FullName)) throw new Exception("The archive survived disposal of its workspace.");
        Console.WriteLine("PASS: temporary update archives are reclaimed only after their lease or legacy owner has expired.");
    }
}
