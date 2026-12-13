using System.Text.Json;

namespace Pnt;

static partial class CoordinatorChecks
{
    static async Task CheckPrepareClusterChanges(string directory)
    {
        using var leader = Certificate.Load(Path.Combine(directory, "prepare-cluster-leader.pfx"));
        using var first = Certificate.Load(Path.Combine(directory, "prepare-cluster-first.pfx"));
        using var second = Certificate.Load(Path.Combine(directory, "prepare-cluster-second.pfx"));
        var leaderId = Certificate.Id(leader);
        using var db = Create(Path.Combine(directory, "prepare-cluster.db"), leader, [leader, first, second]);
        var audit = CoordinatorState.Bootstrap(db, leader, Release);
        CoordinatorState.Activate(db);
        var ready = CoordinatorState.Complete(db, leader, audit.Configuration.Revision).Configuration;
        var preparation = CoordinatorUpdateState.Accept(db, leaderId, ready.Revision, Guid.NewGuid(), leaderId, prepareOnly: true);
        var release = new string('a', 40);
        CoordinatorRolloutState.PinRelease(db, leaderId, ready.Revision, preparation.Id, release);
        Require(!CoordinatorUpdateState.BlocksClusterChanges(db) && CoordinatorUpdateControl.Snapshot(db, ready).Mode == CoordinatorState.Ready,
            "Preparing release kits applied rollout restrictions");

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var runtime = new CoordinatorRolloutRuntime(db, leader);
        var work = runtime.WorkUntilCanceled(preparation.Id, (pass, _) => Task.Delay(Timeout.InfiniteTimeSpan, pass), timeout.Token);
        var ordered = ready.Members.OrderByDescending(member => member.Priority).ToArray();
        var changed = CoordinatorState.Place(db, leader, ready.Revision, ordered[2].Node, ordered[0].Node, ordered[1].Node).Configuration;
        await work.WaitAsync(timeout.Token);

        var snapshot = CoordinatorUpdateControl.Snapshot(db, changed);
        Require(changed.Revision != ready.Revision && snapshot.Operation?.Phase == CoordinatorUpdateState.Aborted &&
            snapshot.Mode == CoordinatorState.Ready && !CoordinatorUpdateState.BlocksClusterChanges(db),
            "Changing the roster left an obsolete preparation waiting in the update queue");
        Reject<InvalidOperationException>(() => CoordinatorUpdateState.FinishPreparation(db, leaderId, preparation, release, upToDate: false),
            "An obsolete preparation published success under the previous revision");
        var start = CoordinatorUpdateState.Accept(db, leaderId, changed.Revision, Guid.NewGuid(), leaderId,
            expectedOperation: preparation.Id);
        Require(start.Id != preparation.Id && !start.PrepareOnly && CoordinatorUpdateState.BlocksClusterChanges(db),
            "An obsolete preparation blocked a new rollout, or the actual rollout did not protect the cluster");
        Reject<InvalidOperationException>(() => CoordinatorState.Place(db, leader, changed.Revision,
            ordered[1].Node, ordered[0].Node, ordered[2].Node), "A real update allowed the roster to change");
        Console.WriteLine("PASS: kit preparation allows cluster changes and a superseded preparation releases the update queue");
    }

    static async Task CheckLocalPreparationLifetime(string directory)
    {
        using var leader = Certificate.Load(Path.Combine(directory, "preparation-lifetime.pfx"));
        var leaderId = Certificate.Id(leader);
        using var db = Create(Path.Combine(directory, "preparation-lifetime.db"), leader, [leader]);
        var audit = CoordinatorState.Bootstrap(db, leader, Release);
        CoordinatorState.Activate(db);
        var revision = CoordinatorState.Complete(db, leader, audit.Configuration.Revision).Configuration.Revision;
        var operation = CoordinatorUpdateState.Accept(db, leaderId, revision, Guid.NewGuid(), leaderId);
        var target = new string('d', 40);
        CoordinatorRolloutState.PinRelease(db, leaderId, revision, operation.Id, target);
        CoordinatorRolloutState.Begin(db, leaderId, revision, operation.Id, target,
            [new(leaderId, "linux-x64-debian13", new string('a', 64))]);

        var scheduler = new CoordinatorRolloutRuntime(db, leader);
        using var service = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var finishPreparation = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var pass = CancellationToken.None;
        var preparationLifetime = CancellationToken.None;
        Task preparation = Task.CompletedTask;

        await scheduler.WorkUntilCanceled(operation.Id, (passToken, lifetime) =>
        {
            pass = passToken;
            preparationLifetime = lifetime;
            preparation = finishPreparation.Task.WaitAsync(lifetime);
            return Task.CompletedTask;
        }, service.Token);
        Require(pass.IsCancellationRequested && !preparationLifetime.IsCancellationRequested && !preparation.IsCompleted,
            "Finishing a coordinator poll interrupted its local preparation");
        finishPreparation.SetResult();
        await preparation.WaitAsync(service.Token);

        var polling = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var nextPass = scheduler.WorkUntilCanceled(operation.Id, (passToken, _) =>
        {
            polling.SetResult();
            return Task.Delay(Timeout.InfiniteTimeSpan, passToken);
        }, service.Token);
        await polling.Task.WaitAsync(service.Token);
        Require(CoordinatorUpdateState.Abort(db, leaderId, revision, operation.Id), "The preparation could not be aborted");
        await nextPass.WaitAsync(service.Token);
        Require(CoordinatorUpdateState.Load(db)?.Phase == CoordinatorUpdateState.Aborting,
            "Canceling the poll lost the persisted abort request");

        service.Cancel();
        Require(preparationLifetime.IsCancellationRequested, "Stopping the service did not cancel the preparation lifetime");
        Console.WriteLine("PASS: coordinator preparation survives polling, and abort and service shutdown remain cancellable");
    }

    static void CheckUpdateCommands(string directory)
    {
        CheckUpdateOutput();
        using var leader = Certificate.Load(Path.Combine(directory, "update-control-leader.pfx"));
        var leaderId = Certificate.Id(leader);
        var path = Path.Combine(directory, "update-control.db");
        var package = new CoordinatorRolloutMember(leaderId, "linux-x64-debian13", new('a', 64), PackageBytes: 132_799_020);
        var first = new string('c', 40);
        var second = new string('d', 40);
        CoordinatorUpdateMilestone lastPreparation;
        CoordinatorUpdateMilestone lastUpdate;
        using (var db = Create(path, leader, [leader]))
        {
            var audit = CoordinatorState.Bootstrap(db, leader, Release);
            CoordinatorState.Activate(db);
            var revision = CoordinatorState.Complete(db, leader, audit.Configuration.Revision).Configuration.Revision;
            CoordinatorUpdateOperation Submit(bool prepareOnly = false, Guid? expected = null) =>
                CoordinatorUpdateState.Accept(db, leaderId, revision, Guid.NewGuid(), leaderId, prepareOnly, expected);
            CoordinatorRolloutPlan Freeze(CoordinatorUpdateOperation operation, string release)
            {
                CoordinatorRolloutState.PinRelease(db, leaderId, revision, operation.Id, release);
                return CoordinatorRolloutState.Begin(db, leaderId, revision, operation.Id, release, [package]);
            }
            void Save(CoordinatorRolloutPlan before, CoordinatorRolloutPlan after) =>
                Require(CoordinatorRolloutState.Save(db, leaderId, before, after), "A valid rollout command was rejected");

            var prepare = Submit(prepareOnly: true, expected: Guid.Empty);
            Require(prepare.PrepareOnly && Submit(expected: Guid.Empty).Id == prepare.Id,
                "A concurrent start did not report the operation that was already preparing packages");
            Reject<InvalidOperationException>(() => Freeze(prepare, first), "Prepare-only request entered cluster audit");
            Require(CoordinatorUpdateState.FinishPreparation(db, leaderId, prepare, first, upToDate: false) &&
                CoordinatorUpdateState.Load(db)?.Phase == CoordinatorUpdateState.Prepared && CoordinatorRolloutState.Load(db) is null &&
                CoordinatorRolloutRuntime.History(db).LastPrepared is { Release: var prepared } && prepared == first,
                "Preparing only did not persist its success independent of rollout state");

            var beforePlan = Submit(expected: prepare.Id);
            Require(CoordinatorUpdateState.Abort(db, leaderId, revision, beforePlan.Id) &&
                CoordinatorUpdateState.Load(db)?.Phase == CoordinatorUpdateState.Aborted,
                "Aborting pending package preparation did not close the operation");
            Reject<InvalidOperationException>(() => Freeze(beforePlan, first), "A canceled preparation opened a stale rollout");

            var beforeGrant = Submit(expected: beforePlan.Id);
            var plan = Freeze(beforeGrant, second);
            Require(plan.Members.Single().PackageBytes == package.PackageBytes, "The plan lost the verified package length");
            var lowSpace = new CoordinatorRolloutObservation(CoordinatorRolloutRuntime.SpaceRequired, Release, Audit: true);
            var readyToInstall = new CoordinatorRolloutObservation("prepared", Release, Audit: true, Prepared: true);
            Require(CoordinatorRolloutRuntime.ReclaimCandidate([readyToInstall, lowSpace, lowSpace]) == 1 &&
                CoordinatorRolloutRuntime.ReclaimCandidate([lowSpace, lowSpace with { Phase = CoordinatorRolloutRuntime.Reclaiming }]) == -1 &&
                CoordinatorRolloutRuntime.ReclaimCandidate([lowSpace, readyToInstall with { Audit = false }]) == -1,
                "The coordinator issued overlapping space grants or did so before audit");

            var relocate = new CoordinatorRolloutCommand(Guid.NewGuid(), audit.Configuration.Cluster, revision, leaderId,
                "0123456789abcdef", beforeGrant.Id, beforeGrant.Created, "prepare-space", second,
                "win-x64", new string('b', 64), SpaceUntil: App.Now + 120_000);
            db.WriteCoordinatorRolloutNode("coordinator:local-rollout", JsonSerializer.Serialize(
                new LocalCoordinatorRollout(beforeGrant.Id, beforeGrant.Created, revision, second, package.Target,
                    package.Sha256, Release, CoordinatorRolloutRuntime.AuditUpdate, true, false), App.Json));
            Require(CoordinatorRolloutRuntime.AcceptsUpdatePlacement(db, relocate) &&
                !CoordinatorRolloutRuntime.AcceptsUpdatePlacement(db, relocate with { SpaceUntil = App.Now - 1 }) &&
                !CoordinatorRolloutRuntime.AcceptsUpdatePlacement(db, relocate with { Generation = relocate.Generation + 1 }) &&
                !CoordinatorRolloutRuntime.AcceptsUpdatePlacement(db, relocate with { Verb = "prepare" }),
                "Space grants were not fenced by deadline, operation generation, and explicit coordinator command");
            Reject<InvalidOperationException>(() => CoordinatorUpdateState.Abort(db, leaderId, revision, beforePlan.Id),
                "Abort for a previous operation canceled a replacement");
            var staged = CoordinatorRolloutState.MarkPrepared(plan, leaderId, true, true);
            Save(plan, staged);
            var staleGrant = CoordinatorRolloutState.GrantNext(staged, leaderId);
            Require(CoordinatorUpdateState.Abort(db, leaderId, revision, beforeGrant.Id) &&
                CoordinatorUpdateState.Load(db)?.Phase == CoordinatorUpdateState.Aborting &&
                !CoordinatorRolloutState.Save(db, leaderId, staged, staleGrant), "An installer grant crossed the persisted abort barrier");
            Require(Submit().Id == beforeGrant.Id && CoordinatorRolloutState.FinishAbort(db, leaderId, staged) &&
                CoordinatorUpdateState.Load(db)?.Phase == CoordinatorUpdateState.Aborted &&
                CoordinatorRolloutState.Load(db)?.Members.Single() is { AuditReady: false, Staged: false, Grant: null },
                "Aborting an audited rollout did not require reclamation or close its plan safely");
            db.WriteCoordinatorRolloutNode("coordinator:local-rollout", JsonSerializer.Serialize(
                new LocalCoordinatorRollout(beforeGrant.Id, beforeGrant.Created, revision, second, package.Target,
                    package.Sha256, Release, CoordinatorUpdateState.Aborted, false, false), App.Json));
            Require(!CoordinatorUpdateState.BlocksClusterChanges(db) && CoordinatorRolloutRuntime.CanRecoverCoordinator(db) &&
                CoordinatorRolloutRuntime.LocalMode(db) == CoordinatorState.Ready,
                "A canceled update kept blocking node or cluster operations after leaving audit");

            var install = Submit(expected: beforeGrant.Id);
            plan = Freeze(install, second);
            staged = CoordinatorRolloutState.MarkPrepared(plan, leaderId, true, true);
            Save(plan, staged);
            var granted = CoordinatorRolloutState.GrantNext(staged, leaderId);
            Save(staged, granted);
            Reject<InvalidOperationException>(() => CoordinatorUpdateState.Abort(db, leaderId, revision, install.Id),
                "Abort was accepted after an installation grant");
            var failed = CoordinatorRolloutState.RecordFailure(granted, leaderId, granted.Members.Single().Grant!.Value, "Fixture rollback");
            Save(granted, failed);
            Reject<InvalidOperationException>(() => CoordinatorUpdateState.Abort(db, leaderId, revision, install.Id),
                "Abort was accepted between retries after an installer had run");
            granted = CoordinatorRolloutState.GrantNext(failed, leaderId);
            Save(failed, granted);
            var installed = CoordinatorRolloutState.RecordSuccess(granted, leaderId, granted.Members.Single().Grant!.Value);
            Save(granted, installed);
            Save(installed, CoordinatorRolloutState.Complete(installed));
            var history = CoordinatorRolloutRuntime.History(db);
            lastPreparation = history.LastPrepared ?? throw new Exception("Missing last preparation");
            lastUpdate = history.LastUpdated ?? throw new Exception("Missing last successful update");
            Require(lastPreparation.Operation == install.Id && lastPreparation.Release == second && lastPreparation.At <= lastUpdate.At &&
                lastUpdate.Operation == install.Id && lastUpdate.Release == second, "The cluster did not save separate lifecycle timestamps");

            var noChange = Submit(expected: install.Id);
            CoordinatorRolloutState.PinRelease(db, leaderId, revision, noChange.Id, second);
            Require(CoordinatorUpdateState.FinishPreparation(db, leaderId, noChange, second, upToDate: true) &&
                CoordinatorUpdateState.Load(db)?.Phase == CoordinatorUpdateState.UpToDate &&
                CoordinatorRolloutRuntime.History(db).LastUpdated == lastUpdate, "A no-op update replaced successful update history");
            Reject<InvalidOperationException>(() => Submit(expected: install.Id), "A stale start replaced a terminal operation");
        }

        using var reopened = new Store(path);
        var persisted = CoordinatorRolloutRuntime.History(reopened);
        Require(persisted.LastPrepared == lastPreparation && persisted.LastUpdated == lastUpdate,
            "Update history was lost when the coordinator database was reopened");
        Console.WriteLine("PASS: prepare-only, guarded abort, and durable update history");
    }

    static void CheckUpdateOutput()
    {
        var operation = Guid.NewGuid();
        const long at = 1_700_000_000_000;
        var view = new CoordinatorUpdateView("ready", "coordinator", "1.1.5", null, null, null, null,
            [new("linux-x64-debian13", "failed", null, "current package error")], [],
            LastUpdate: new(operation, new string('a', 40), at),
            Errors: [new(operation, at, "recorded coordinator error")]);

        string Output(string action, CoordinatorUpdateView snapshot)
        {
            var original = Console.Out;
            using var captured = new StringWriter();
            try
            {
                Console.SetOut(captured);
                UpdateCommand.Print(snapshot, action);
                return captured.ToString();
            }
            finally { Console.SetOut(original); }
        }

        var status = Output("status", view);
        Require(status.Contains("current package error") && status.Contains("Последнее успешное обновление") &&
            !status.Contains("recorded coordinator error"), "Update status omitted current information or included the coordinator log");
        var logs = Output("logs", view);
        Require(logs.Contains("recorded coordinator error") && logs.Contains(operation.ToString("N")) &&
            logs.Contains("2023-11-14 22:13:20Z") && !logs.Contains("current package error"),
            "Update logs did not show the historical entries separately");
        Require(Output("logs", view with { Errors = [] }).Contains("Журнал ошибок обновления пуст."),
            "Update logs omitted the empty journal message");
    }
}
