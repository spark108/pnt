namespace Pnt;

static partial class CoordinatorChecks
{
    static void CheckColdReturnPaths()
    {
        var coordinator = new string('a', 16);
        var target = new string('b', 16);
        var backup = new string('c', 16);
        var relay = new string('d', 16);
        var unknown = new string('e', 16);

        ColdMigrationMember Node(string id, string phase, params string[][] paths) =>
            new(new(id, id, "linux-x64-debian13"), Guid.NewGuid(), Phase: phase, ReturnPaths: paths);

        var requiresRelay = Node(target, "staged", [coordinator, relay, target]);
        var direct = Node(relay, "staged", [coordinator, relay]);
        var viaOther = Node(backup, "staged", [coordinator, target, backup]);
        var noPath = Node(unknown, "staged");
        Require(CoordinatorColdMigration.ColdInstallOrder([requiresRelay, viaOther, direct], coordinator)
            .Select(member => member.Entry.Node).SequenceEqual([relay, target, backup]),
            "The cold plan selected a higher-ranked machine before its confirmed lower relay");
        Require(CoordinatorColdMigration.ColdInstallOrder([requiresRelay, viaOther, direct with { Phase = "verified" }], coordinator)
            .Select(member => member.Entry.Node).SequenceEqual([target, backup]),
            "A verified relay did not unlock the dependence of the next cold installation");
        Require(CoordinatorColdMigration.ColdInstallOrder([requiresRelay, direct with { Phase = "failed" }, noPath], coordinator).Length == 0 &&
            CoordinatorColdMigration.ColdInstallOrder([requiresRelay, direct with { ReturnPaths = [[coordinator, target, relay]] }], coordinator).Length == 0 &&
            CoordinatorColdMigration.ColdInstallOrder([Node(target, "frozen", [coordinator, unknown])], coordinator).Length == 0,
            "An unreachable, cyclic or wrong-target path was treated as evidence for a safe cold installation");
        Console.WriteLine("PASS: cold installation selects only verified relay predecessors and reports blocked return paths");
    }
}
