using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Pnt;

static partial class CoordinatorChecks
{
    static void CheckAdministratorKey(string directory)
    {
        using var owner = Certificate.Load(Path.Combine(directory, "admin-pin-owner.pfx"));
        using var successor = Certificate.Load(Path.Combine(directory, "admin-pin-successor.pfx"));
        using var observer = Certificate.Load(Path.Combine(directory, "admin-pin-observer.pfx"));
        using var administrator = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var anotherAdministrator = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var wrongCurve = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var ownerId = Certificate.Id(owner);
        var successorId = Certificate.Id(successor);
        var key = Convert.ToBase64String(administrator.ExportSubjectPublicKeyInfo());
        var other = Convert.ToBase64String(anotherAdministrator.ExportSubjectPublicKeyInfo());
        X509Certificate2[] members = [owner, successor, observer];
        using var coordinator = Create(Path.Combine(directory, "admin-pin-owner.db"), owner, members);
        using var follower = Create(Path.Combine(directory, "admin-pin-successor.db"), successor, members);
        using var lagging = Create(Path.Combine(directory, "admin-pin-observer.db"), observer, members);
        using var revoked = Create(Path.Combine(directory, "admin-pin-revoked.db"), owner, members);
        var audit = CoordinatorState.Bootstrap(coordinator, owner, Release);
        CoordinatorState.Activate(coordinator);
        foreach (var node in new[] { follower, lagging, revoked })
        {
            CoordinatorState.Import(node, audit, ownerId);
            CoordinatorState.Activate(node);
        }
        Reject<InvalidOperationException>(() => CoordinatorState.PinAdministratorKey(coordinator, owner, audit.Configuration.Revision, key),
            "Audit could pin a permanent administrative key");
        var ready = CoordinatorState.Complete(coordinator, owner, audit.Configuration.Revision);
        Require(!JsonSerializer.Serialize(ready, App.Json).Contains("administratorKey", StringComparison.Ordinal) &&
            CoordinatorState.Accept(follower, ready), "An unset key changed legacy signatures or serialization");
        Reject<ArgumentException>(() => CoordinatorState.PinAdministratorKey(coordinator, owner, ready.Configuration.Revision, key + "\n"),
            "A noncanonical Base64 encoding was accepted");
        Reject<ArgumentException>(() => CoordinatorState.PinAdministratorKey(coordinator, owner, ready.Configuration.Revision,
            Convert.ToBase64String(wrongCurve.ExportSubjectPublicKeyInfo())), "The administrative trust root accepted a different curve");
        Reject<UnauthorizedAccessException>(() => CoordinatorState.PinAdministratorKey(follower, successor, ready.Configuration.Revision, key),
            "An ordinary member installed an administrative key");

        var pinned = CoordinatorState.PinAdministratorKey(coordinator, owner, ready.Configuration.Revision, key);
        var revision = pinned.Configuration.Revision;
        Require(pinned.Configuration.AdministratorKey == key && pinned.Authority?.AdminKeyPin == key &&
            pinned.Configuration.Members.SequenceEqual(ready.Configuration.Members) &&
            !CoordinatorState.Accept(follower, pinned with { Configuration = pinned.Configuration with { AdministratorKey = other } }) &&
            !CoordinatorState.Accept(follower, pinned with { Authority = pinned.Authority! with { AdminKeyPin = other } }) &&
            CoordinatorState.Accept(follower, pinned) && CoordinatorState.Accept(revoked, pinned),
            "The pin was unsigned, altered the roster or could not synchronize to a pinned participant");
        Require(CoordinatorState.PinAdministratorKey(coordinator, owner, revision, key).Configuration.Revision == revision,
            "Reapplying the same public key was not idempotent");
        Reject<InvalidOperationException>(() => CoordinatorState.PinAdministratorKey(coordinator, owner, revision, other),
            "The pinned administrative key could be replaced");

        var revokedTarget = CoordinatorRevocation.Sign(new(pinned.Configuration.Cluster, Guid.NewGuid(), successorId,
            Certificate.Fingerprint(successor)), administrator);
        Require(CoordinatorRevocations.Apply(revoked, [revokedTarget]).Length == 1 && revoked.Resolve(successorId) is null,
            "A revoked successor was still available through the public node resolver");
        Reject<ArgumentException>(() => CoordinatorState.Transfer(revoked, owner, revision, successorId),
            "The signed roster allowed an ordinary transfer to a revoked successor");
        Reject<UnauthorizedAccessException>(() => CoordinatorRolloutHandoffState.Request(revoked, owner, revision, successorId),
            "The signed rollout roster allowed a handoff to a revoked successor");

        var refusal = CoordinatorRevocation.Sign(new(pinned.Configuration.Cluster, Guid.NewGuid(), ownerId,
            Certificate.Fingerprint(owner)), administrator);
        Require(CoordinatorRevocations.Apply(revoked, [refusal]).Length == 1 && CoordinatorRevocations.Apply(follower, [refusal]).Length == 1,
            "The test participants could not establish signed administrative revocation");
        Reject<UnauthorizedAccessException>(() => CoordinatorState.Transfer(revoked, owner, revision, successorId),
            "A revoked local coordinator could still change the authority chain");
        var transfer = CoordinatorState.Transfer(coordinator, owner, revision, successorId);
        Require(!CoordinatorState.Accept(follower, transfer) && transfer.Configuration.AdministratorKey == key &&
            transfer.Authority?.Steps is [{ AdminKeyPin: var historic }] && historic == key,
            "A follower accepted a fresh transition from a revoked signer or the successor lost the administrative key");
        var tampered = transfer with
        {
            Authority = transfer.Authority! with { Steps = [transfer.Authority.Steps[0] with { AdminKeyPin = other }] }
        };
        Require(CoordinatorState.AdministratorPinFromChain(lagging, tampered) is null && !CoordinatorState.Accept(lagging, tampered),
            "A first synchronization could extract a key from altered authority history");
        var prefix = CoordinatorState.AdministratorPinFromChain(lagging, transfer);
        Require(prefix is { Configuration.Revision: var prefixRevision, Authority.AdminKeyPin: var prefixKey } &&
            prefixRevision == revision && prefixKey == key &&
            CoordinatorState.Accept(lagging, prefix) && CoordinatorRevocations.Apply(lagging, [refusal]).Length == 1 &&
            !CoordinatorState.Accept(lagging, transfer) && CoordinatorState.Load(lagging)?.Configuration.AdministratorKey == key,
            "A first synchronization could not pin the key, apply the revocation and reject the untrusted tail independently");
        Console.WriteLine("PASS: one-time administrative key, legacy signature compatibility, signed propagation and revoked authority guard");
        CheckAdministratorRecovery(directory);
        CheckRevokedMembershipRemoval(directory);
        CheckSignedMembershipAdmission(directory);
    }

    static void CheckAdministratorRecovery(string directory)
    {
        using var owner = Certificate.Load(Path.Combine(directory, "admin-recovery-owner.pfx"));
        using var successor = Certificate.Load(Path.Combine(directory, "admin-recovery-successor.pfx"));
        using var witness = Certificate.Load(Path.Combine(directory, "admin-recovery-witness.pfx"));
        using var child = Certificate.Load(Path.Combine(directory, "admin-recovery-child.pfx"));
        using var admin = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ownerId = Certificate.Id(owner);
        var successorId = Certificate.Id(successor);
        var successorFingerprint = Certificate.Fingerprint(successor);
        var childId = Certificate.Id(child);
        var key = Convert.ToBase64String(admin.ExportSubjectPublicKeyInfo());
        X509Certificate2[] members = [owner, successor, witness, child];
        Store Open(string name, X509Certificate2 identity) => Create(Path.Combine(directory, name + ".db"), identity, members, ownerId, childId);
        using var coordinator = Open("admin-recovery-owner", owner);
        using var target = Open("admin-recovery-successor", successor);
        using var targetClone = Open("admin-recovery-clone", successor);
        using var observer = Open("admin-recovery-witness", witness);
        using var dependent = Open("admin-recovery-child", child);
        var audit = CoordinatorState.Bootstrap(coordinator, owner, Release);
        CoordinatorState.Activate(coordinator);
        var ready = CoordinatorState.Complete(coordinator, owner, audit.Configuration.Revision);
        var pinned = CoordinatorState.PinAdministratorKey(coordinator, owner, ready.Configuration.Revision, key);
        foreach (var node in new[] { target, targetClone, observer, dependent })
        {
            CoordinatorState.Import(node, audit, ownerId);
            CoordinatorState.Activate(node);
            Require(CoordinatorState.Accept(node, pinned), "Recovery fixture did not pin the cluster and administrator");
        }
        var current = pinned.Configuration;
        var revoked = CoordinatorRevocation.Sign(new(current.Cluster, Guid.NewGuid(), ownerId, Certificate.Fingerprint(owner)), admin);
        var decision = new CoordinatorRecovery(current.Cluster, current.Revision, Guid.NewGuid(), successorId, successorFingerprint, revoked);
        var recovery = CoordinatorRecovery.Sign(decision, admin);
        Reject<InvalidOperationException>(() => CoordinatorState.RecoverCoordinator(target, successor, recovery),
            "Recovery briefly granted authority without durably revoking the predecessor");
        foreach (var node in new[] { target, targetClone, dependent })
            Require(CoordinatorRevocations.Apply(node, [revoked]).Length == 1, "Could not apply the administrative revocation in the fixture");
        Reject<UnauthorizedAccessException>(() => CoordinatorState.RecoverCoordinator(dependent, child, recovery),
            "A node that is not the assigned successor applied the recovery");
        var assignChild = CoordinatorRecovery.Sign(decision with { Successor = childId, SuccessorFingerprint = Certificate.Fingerprint(child) }, admin);
        Reject<InvalidOperationException>(() => CoordinatorState.RecoverCoordinator(dependent, child, assignChild),
            "Administrative recovery installed a dependent child as global coordinator");
        var wrongRevision = CoordinatorRecovery.Sign(decision with { Previous = Guid.NewGuid() }, admin);
        Reject<InvalidOperationException>(() => CoordinatorState.RecoverCoordinator(target, successor, wrongRevision),
            "Recovery crossed a different pinned authority revision");

        var lease = new LocalCoordinatorRollout(Guid.NewGuid(), 1, current.Revision, Release, "linux-x64-debian13",
            new string('a', 64), Release, CoordinatorRolloutRuntime.AuditUpdate, true, true);
        target.WriteCoordinatorRolloutNode("coordinator:local-rollout", JsonSerializer.Serialize(lease, App.Json));
        Reject<InvalidOperationException>(() => CoordinatorState.RecoverCoordinator(target, successor, recovery),
            "Recovery discarded the successor's audit lease");
        target.WriteCoordinatorRolloutNode("coordinator:local-rollout", "null");

        var recovered = CoordinatorState.RecoverCoordinator(target, successor, recovery);
        Require(recovered.Configuration.Coordinator == successorId && recovered.Configuration.Previous == current.Revision &&
            recovered.Configuration.Members.SequenceEqual(current.Members) && recovered.Certificate.Length == 0 && recovered.Signature.Length == 0 &&
            CoordinatorState.RecoverCoordinator(target, successor, recovery).Configuration.Revision == decision.Revision &&
            !CoordinatorState.Accept(targetClone, recovered) && !CoordinatorState.Accept(observer, recovered),
            "Recovery required the previous node signature, rewrote the roster, replayed, or bypassed local authorization or revocation");
        CoordinatorRevocations.Apply(observer, [revoked]);
        var mixed = recovered with { Authority = recovered.Authority! with { AdminKeyPin = key } };
        Require(!CoordinatorState.Accept(observer, mixed) &&
            !CoordinatorState.Accept(observer, recovered with { Certificate = owner.RawData }) &&
            CoordinatorState.Accept(observer, recovered), "A mixed signature envelope was accepted or signed recovery did not synchronize");

        var handed = CoordinatorState.Transfer(target, successor, decision.Revision, Certificate.Id(witness));
        Require(handed.Authority?.Steps.Any(step => step.Recovery?.Decision.Revision == decision.Revision) == true &&
            CoordinatorState.Accept(dependent, handed) && CoordinatorState.Accept(observer, handed),
            "A later ordinary transfer lost its administrative recovery or could not catch up through the recovery history");
        Reject<InvalidOperationException>(() => CoordinatorState.RecoverCoordinator(target, successor, recovery),
            "Replaying recovery could displace a later acting coordinator");
        Console.WriteLine("PASS: administrator recovery fences the revoked coordinator, requires local activation and retains signed recovery history");
    }

    static void CheckRevokedMembershipRemoval(string directory)
    {
        using var owner = Certificate.Load(Path.Combine(directory, "roster-removal-owner.pfx"));
        using var parent = Certificate.Load(Path.Combine(directory, "roster-removal-parent.pfx"));
        using var child = Certificate.Load(Path.Combine(directory, "roster-removal-child.pfx"));
        using var peer = Certificate.Load(Path.Combine(directory, "roster-removal-peer.pfx"));
        using var outsider = Certificate.Load(Path.Combine(directory, "roster-removal-outsider.pfx"));
        using var admin = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ownerId = Certificate.Id(owner);
        var parentId = Certificate.Id(parent);
        var childId = Certificate.Id(child);
        var peerId = Certificate.Id(peer);
        X509Certificate2[] nodes = [owner, parent, child, peer];
        Store Open(string suffix, X509Certificate2 identity) => Create(Path.Combine(directory, "roster-removal-" + suffix + ".db"), identity, nodes, parentId, childId);
        using var coordinator = Open("owner", owner);
        using var excluded = Open("parent", parent);
        using var follower = Open("peer", peer);
        using var uneven = Open("uneven", peer);
        using var lagging = Open("child", child);
        var audit = CoordinatorState.Bootstrap(coordinator, owner, Release);
        CoordinatorState.Activate(coordinator);
        var ready = CoordinatorState.Complete(coordinator, owner, audit.Configuration.Revision);
        var pinned = CoordinatorState.PinAdministratorKey(coordinator, owner, ready.Configuration.Revision,
            Convert.ToBase64String(admin.ExportSubjectPublicKeyInfo()));
        foreach (var node in new[] { excluded, follower, uneven, lagging })
        {
            CoordinatorState.Import(node, audit, ownerId);
            CoordinatorState.Activate(node);
            Require(CoordinatorState.Accept(node, pinned), "Could not establish the membership baseline");
        }
        var current = pinned.Configuration;
        var revocation = CoordinatorRevocation.Sign(new(current.Cluster, Guid.NewGuid(), parentId, Certificate.Fingerprint(parent)), admin);
        Reject<UnauthorizedAccessException>(() => CoordinatorState.RemoveRevokedMember(coordinator, owner, current.Revision, revocation),
            "A membership change used a revocation which had not been applied");
        Require(CoordinatorRevocations.Apply(coordinator, [revocation]).Length == 1, "Could not record the authorized revocation");
        Reject<InvalidOperationException>(() => CoordinatorState.RemoveRevokedMember(coordinator, owner, current.Revision, revocation),
            "A membership change orphaned a dependent node");
        var relocated = CoordinatorState.PlaceParent(coordinator, owner, current.Revision, childId, ownerId);
        var baseRevision = relocated.Configuration.Revision;
        var removed = CoordinatorState.RemoveRevokedMember(coordinator, owner, baseRevision, revocation);
        var removalRevision = removed.Configuration.Revision;
        Require(removed.Configuration.Previous == baseRevision &&
            removed.Configuration.Members.SequenceEqual(relocated.Configuration.Members.Where(member => member.Node != parentId)) &&
            coordinator.Nodes().Any(node => node.Id == parentId && !node.Removed) && coordinator.Resolve(parentId) is null &&
            CoordinatorState.RemoveRevokedMember(coordinator, owner, removalRevision, revocation).Configuration.Revision == removalRevision,
            "Removal changed placement or priority, erased the raw identity, or could not be replayed safely");
        Reject<InvalidOperationException>(() => CoordinatorState.RemoveRevokedMember(coordinator, owner, baseRevision, revocation),
            "A stale expected revision rewrote the membership table");
        Require(!CoordinatorState.Accept(follower, removed), "A recipient accepted membership removal before applying the administrator revocation");
        foreach (var node in new[] { excluded, follower, uneven, lagging })
            Require(CoordinatorRevocations.Apply(node, [revocation]).Length == 1, "A participant did not record the published revocation");
        var otherDecision = CoordinatorRevocation.Sign(revocation.Decision with { Decision = Guid.NewGuid() }, admin);
        var swapped = removed with { Authority = removed.Authority! with { Removal = otherDecision } };
        var wrongRoster = removed.Configuration with
        {
            Members = relocated.Configuration.Members.Where(member => member.Node != peerId).ToArray()
        };
        var signedWrongRoster = CoordinatorMigration.Sign(JsonSerializer.SerializeToUtf8Bytes(new
            { Purpose = "pnt-coordinator-member-removal-v1", Configuration = wrongRoster, Removal = revocation }, App.Json), owner);
        var arbitrary = removed with { Configuration = wrongRoster, Signature = signedWrongRoster };
        var outsiderId = Certificate.Id(outsider);
        uneven.ChangeCoordinatorMembership(tx =>
        {
            tx.PutNode(new Node(outsiderId, "Unrelated raw node", "127.0.0.1", Certificate.Fingerprint(outsider), App.Now));
            return true;
        });
        Require(!CoordinatorState.Accept(follower, swapped) && !CoordinatorState.Accept(follower, arbitrary) &&
            !CoordinatorState.Accept(excluded, removed) && !CoordinatorState.Accept(uneven, removed) &&
            CoordinatorState.Accept(follower, removed) && follower.NodePlacements().Single().Parent == ownerId,
            "A forged removal, unknown raw member or removed self was accepted, or revised placement was lost");

        var handed = CoordinatorState.Transfer(coordinator, owner, removalRevision, peerId);
        Require(handed.Authority?.Steps.Any(step => step.Removal?.Decision == revocation.Decision) == true &&
            CoordinatorState.Accept(follower, handed) && CoordinatorState.Accept(lagging, handed),
            "Later authority history lost removal or could not catch up with a historical identity retained locally");
        Console.WriteLine("PASS: signed roster removal preserves topology and historical identities and rejects mismatched or replayed revisions");
    }

    static void CheckSignedMembershipAdmission(string directory)
    {
        using var leader = Certificate.Load(Path.Combine(directory, "roster-admission-leader.pfx"));
        using var follower = Certificate.Load(Path.Combine(directory, "roster-admission-follower.pfx"));
        using var candidate = Certificate.Load(Path.Combine(directory, "roster-admission-candidate.pfx"));
        var leaderId = Certificate.Id(leader);
        var followerId = Certificate.Id(follower);
        var enrolledId = Certificate.Id(candidate);
        var fingerprint = Certificate.Fingerprint(candidate);
        var leaderFingerprint = Certificate.Fingerprint(leader);
        var request = Guid.NewGuid();
        var clusterKey = new string('a', 64);
        X509Certificate2[] members = [leader, follower];
        var primaryPath = Path.Combine(directory, "roster-admission-leader.db");
        using var primary = Create(primaryPath, leader, members);
        using var replica = Create(Path.Combine(directory, "roster-admission-follower.db"), follower, members);
        using var lagging = Create(Path.Combine(directory, "roster-admission-lagging.db"), follower, members);
        using var deferred = Create(Path.Combine(directory, "roster-admission-deferred.db"), follower, members);
        using var conflicting = Create(Path.Combine(directory, "roster-admission-conflicting.db"), follower, members);
        var candidatePath = Path.Combine(directory, "roster-admission-candidate.db");
        using var bootstrap = new Store(candidatePath);
        var audit = CoordinatorState.Bootstrap(primary, leader, Release);
        CoordinatorState.Activate(primary);
        var ready = CoordinatorState.Complete(primary, leader, audit.Configuration.Revision);
        foreach (var participant in new[] { replica, lagging, deferred, conflicting })
        {
            CoordinatorState.Import(participant, audit, leaderId);
            CoordinatorState.Activate(participant);
            Require(CoordinatorState.Accept(participant, ready), "The fixture could not pin the admission baseline");
        }
        var previous = ready.Configuration;
        var pending = new JoinRequest(enrolledId, "Signed Candidate", "10.1.3.4", "198.51.100.9", fingerprint, "linux", App.Now,
            EnrollmentNonce: request);
        primary.PutJoin(pending);
        Reject<InvalidOperationException>(() => CoordinatorState.AdmitMember(primary, leader, previous.Revision, enrolledId,
            new string('0', 64), request), "Approval accepted a different candidate certificate");
        Reject<InvalidOperationException>(() => CoordinatorState.AdmitMember(primary, leader, previous.Revision, enrolledId, fingerprint,
            Guid.NewGuid()), "Approval overwrote the nonce from an authenticated pending request");
        Require(primary.JoinRequests().Single().Status == "pending" && primary.Resolve(enrolledId) is null &&
            CoordinatorState.Load(primary)?.Configuration.Revision == previous.Revision, "Failed approval changed durable membership or request state");

        var admitted = CoordinatorState.AdmitMember(primary, leader, previous.Revision, enrolledId, fingerprint, request);
        var own = admitted.Configuration.Members.Single(node => node.Node == enrolledId);
        var descriptor = admitted.Authority!.Admission!.Node;
        using (var reopened = new Store(primaryPath))
            Require(reopened.JoinRequests().Single().Status == "accepted" && reopened.Resolve(enrolledId) == descriptor &&
                CoordinatorState.Load(reopened)?.Configuration.Revision == admitted.Configuration.Revision,
                "The accepted request, Node and authority did not survive as one committed state");
        Require(own.Fingerprint == fingerprint && own.Parent is null && own.Priority < previous.Members.Min(node => node.Priority) &&
            descriptor.BehindNat && CoordinatorState.AdmitMember(primary, leader, admitted.Configuration.Revision, enrolledId,
                fingerprint, request).Configuration.Revision == admitted.Configuration.Revision,
            "The new candidate became related to another host, lost its verified network metadata, or repeated approval advanced authority");
        Reject<InvalidOperationException>(() => CoordinatorState.AdmitMember(primary, leader, previous.Revision, enrolledId, fingerprint, request),
            "A stale approval could replace the current signed roster");

        var forged = admitted with
        {
            Authority = admitted.Authority with { Admission = new(request, descriptor with { Platform = "windows" }) }
        };
        Require(!CoordinatorState.Accept(replica, forged) && replica.Resolve(enrolledId) is null &&
            CoordinatorState.AdmissionEvidenceFromChain(replica, forged).Length == 0 &&
            CoordinatorState.AdmissionEvidenceFromChain(replica, admitted).Single() == descriptor &&
            CoordinatorState.Accept(replica, admitted) && replica.Resolve(enrolledId) == descriptor,
            "Raw gossip was required for admission or an unsigned replacement of the signed descriptor succeeded");
        conflicting.ChangeCoordinatorMembership(tx =>
        {
            tx.PutNode(descriptor with { Cert = Certificate.Fingerprint(follower) });
            return true;
        });
        Require(!CoordinatorState.Accept(conflicting, admitted) &&
            CoordinatorState.Load(conflicting)?.Configuration.Revision == previous.Revision && conflicting.Resolve(enrolledId)?.Cert != fingerprint,
            "A conflicting local identity was overwritten while applying an admission");

        var snapshot = primary.Nodes().Select(value => value.Id == enrolledId ? value with { Name = "Untrusted alias" } : value).ToArray();
        Reject<UnauthorizedAccessException>(() => CoordinatorState.ImportAdmission(bootstrap, candidate, admitted, Guid.NewGuid(),
            leaderId, leaderFingerprint, clusterKey, snapshot), "Onboarding accepted a different request nonce");
        Reject<UnauthorizedAccessException>(() => CoordinatorState.ImportAdmission(bootstrap, candidate, admitted, request,
            leaderId, fingerprint, clusterKey, snapshot), "Onboarding accepted a welcome from a differently pinned TLS certificate");
        Reject<InvalidDataException>(() => CoordinatorState.ImportAdmission(bootstrap, candidate, admitted, request,
            leaderId, leaderFingerprint, clusterKey, snapshot.Where(node => node.Id != followerId).ToArray()), "An incomplete signed roster was imported");
        Require(bootstrap.Get("cluster") is null && bootstrap.Nodes().Count == 0, "A rejected welcome left partly imported data");
        var expectedBootstrap = new CoordinatorEnrollmentBootstrap("127.0.0.1", leaderFingerprint, request, pending.Name, pending.Ip);
        bootstrap.Set(CoordinatorEnrollment.BootstrapKey, JsonSerializer.Serialize(expectedBootstrap with { Nonce = Guid.NewGuid() }, App.Json));
        Reject<InvalidOperationException>(() => CoordinatorState.ImportAdmission(bootstrap, candidate, admitted, request,
            leaderId, leaderFingerprint, clusterKey, snapshot, expectedBootstrap: expectedBootstrap), "A repinned bootstrap request imported a stale welcome");
        bootstrap.Set(CoordinatorEnrollment.BootstrapKey, JsonSerializer.Serialize(expectedBootstrap, App.Json));
        Require(CoordinatorState.ImportAdmission(bootstrap, candidate, admitted, request, leaderId, leaderFingerprint,
            clusterKey, snapshot, expectedBootstrap: expectedBootstrap).Configuration.Revision == admitted.Configuration.Revision && CoordinatorState.WasActivated(bootstrap) &&
            bootstrap.Self() == descriptor && bootstrap.Get("key_hash") == clusterKey && bootstrap.Get("cluster") == previous.Cluster,
            "Pinned welcome did not atomically install the signed descriptor and the matching cluster identity");

        var award = CoordinatorState.Transfer(primary, leader, admitted.Configuration.Revision, enrolledId);
        Require(CoordinatorState.Accept(bootstrap, award), "An enrolled participant could not accept a later signed transfer");
        var moved = CoordinatorState.Transfer(bootstrap, candidate, award.Configuration.Revision, followerId);
        Require(CoordinatorState.Accept(lagging, moved) && lagging.Resolve(enrolledId) == descriptor &&
            CoordinatorState.Load(lagging)?.Configuration.Coordinator == followerId,
            "An offline participant could not replay admission followed by a signature from the new roster member");
        using var admin = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pinned = CoordinatorState.PinAdministratorKey(lagging, follower, moved.Configuration.Revision,
            Convert.ToBase64String(admin.ExportSubjectPublicKeyInfo()));
        var revoke = CoordinatorRevocation.Sign(new(previous.Cluster, Guid.NewGuid(), enrolledId, fingerprint), admin);
        Require(CoordinatorRevocations.Apply(lagging, [revoke]).Length == 1, "Could not revoke the admitted candidate");
        var removed = CoordinatorState.RemoveRevokedMember(lagging, follower, pinned.Configuration.Revision, revoke);
        var prefix = CoordinatorState.AdministratorPinFromChain(deferred, removed);
        Require(prefix is { } && prefix.Configuration.Revision == pinned.Configuration.Revision && CoordinatorState.Accept(deferred, prefix) &&
            deferred.Resolve(enrolledId) == descriptor && CoordinatorRevocations.Apply(deferred, [revoke]).Length == 1 &&
            CoordinatorState.Accept(deferred, removed) && deferred.Resolve(enrolledId) is null && deferred.Nodes().Any(node => node.Id == enrolledId),
            "A first synchronization lost the admitted descriptor before pinning the admin key and replaying its later revocation");
        Reject<UnauthorizedAccessException>(() => CoordinatorState.AdmitMember(lagging, follower, removed.Configuration.Revision, enrolledId,
            fingerprint, Guid.NewGuid()), "The same revoked identity could be admitted again with a fresh nonce");
        Console.WriteLine("PASS: atomic signed admission, persisted roster and join request, nonce and TLS pinning, and late authority catch-up");
    }
}
