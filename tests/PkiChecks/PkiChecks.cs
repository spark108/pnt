using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace Pnt;

static class PkiChecks
{
    static async Task Main()
    {
        var work = Directory.CreateTempSubdirectory("pnt-pki-check-");
        try { await Verify(work.FullName); }
        finally { work.Delete(recursive: true); }
    }

    static async Task Verify(string work)
    {
        var coordinatorPath = Directory.CreateDirectory(Path.Combine(work, "coordinator")).FullName;
        var memberPath = Directory.CreateDirectory(Path.Combine(work, "member")).FullName;
        var replicaPath = Directory.CreateDirectory(Path.Combine(work, "replica")).FullName;
        using var primary = Certificate.Load(Path.Combine(coordinatorPath, "identity.pfx"));
        using var peer = Certificate.Load(Path.Combine(memberPath, "identity.pfx"));
        using var replicaIdentity = Certificate.Load(Path.Combine(replicaPath, "identity.pfx"));
        var source = Certificate.Id(primary);
        var target = Certificate.Id(peer);
        var replicaId = Certificate.Id(replicaIdentity);
        using var coordinatorDb = new Store(Path.Combine(coordinatorPath, "node.db"));
        using var memberDb = new Store(Path.Combine(memberPath, "node.db"));
        using var replicaDb = new Store(Path.Combine(replicaPath, "node.db"));
        var web = new WebConfig(Guid.NewGuid().ToString("N"), true, new string('a', 64), new string('b', 64), App.Now);
        var ftp = new FtpConfig(Guid.NewGuid().ToString("N"), true, App.Now);
        foreach (var (db, own) in new[] { (coordinatorDb, source), (memberDb, target), (replicaDb, replicaId) })
        {
            db.Set("self", own);
            db.Set("cluster", new string('a', 32));
            db.Put(new Node(source, "coordinator", "192.0.2.1", Certificate.Fingerprint(primary), App.Now));
            db.Put(new Node(target, "member", "192.0.2.2", Certificate.Fingerprint(peer), App.Now));
            db.Put(new Node(replicaId, "replica", "192.0.2.3", Certificate.Fingerprint(replicaIdentity), App.Now));
            db.PutWeb(web);
            db.PutFtp(ftp);
        }
        var bootstrap = CoordinatorState.Bootstrap(coordinatorDb, primary, new string('1', 40));
        CoordinatorState.Import(memberDb, bootstrap, source);
        CoordinatorState.Import(replicaDb, bootstrap, source);
        Require(CoordinatorState.Activate(coordinatorDb) && CoordinatorState.Activate(memberDb) && CoordinatorState.Activate(replicaDb),
            "Authority not activated.");
        var configuration = CoordinatorState.Complete(coordinatorDb, primary, bootstrap.Configuration.Revision);
        Require(CoordinatorState.Accept(memberDb, configuration) && CoordinatorState.Accept(replicaDb, configuration), "Member did not confirm configuration.");

        using var coordinatorStorage = new StorageControl(coordinatorPath, source, primary, installationDirectory: coordinatorPath);
        using var memberStorage = new StorageControl(memberPath, target, peer, installationDirectory: memberPath);
        using var replicaStorage = new StorageControl(replicaPath, replicaId, replicaIdentity, installationDirectory: replicaPath);
        PntPkiPrivate.Write(Path.Combine(PntPkiPrivate.DirectoryPath(coordinatorPath), "names.json"),
            JsonSerializer.Serialize(new[] { new { node = target, profile = "acp", names = new[] { "console.pnt.test" } } }, App.Json));
        PkiService? coordinator = null;
        PkiService? member = null;
        PkiService? replicaNode = null;
        var coordinatorAvailable = true;
        var replicaAvailable = false;
        var acquired = new List<string>();
        var retired = new List<string>();
        Task VerifyTrust(string pem, string fingerprint, CancellationToken token)
        {
            using var root = PntPkiCrypto.ReadRoot(pem, fingerprint);
            acquired.Add(fingerprint);
            return Task.CompletedTask;
        }
        Task<bool> RetireTrust(string pem, string fingerprint, CancellationToken token)
        {
            using var root = PntPkiCrypto.ReadRoot(pem, fingerprint);
            retired.Add(fingerprint);
            return Task.FromResult(true);
        }
        Task<Message> Route(string node, Message request, CancellationToken token)
        {
            if (node == source && !coordinatorAvailable) throw new IOException("Coordinator disconnected.");
            if (node == replicaId && !replicaAvailable) throw new IOException("Replica disconnected.");
            return (node == source ? coordinator : node == target ? member : replicaNode)!.Receive(request, token);
        }
        coordinator = new(coordinatorDb, primary, coordinatorStorage, new CoordinatorMigration(coordinatorDb, primary),
            new RouteTransport(coordinatorDb, primary), coordinatorPath, VerifyTrust, Route, RetireTrust);
        member = new(memberDb, peer, memberStorage, new CoordinatorMigration(memberDb, peer),
            new RouteTransport(memberDb, peer), memberPath, VerifyTrust, Route, RetireTrust);
        replicaNode = new(replicaDb, replicaIdentity, replicaStorage, new CoordinatorMigration(replicaDb, replicaIdentity),
            new RouteTransport(replicaDb, replicaIdentity), replicaPath, VerifyTrust, Route, RetireTrust);
        await member.Reconcile(default);
        Require(member.Endpoint is null && !File.Exists(Path.Combine(memberPath, "pki-private", "root-ca.key")),
            "A member without the coordinator issued its own certificate.");
        await coordinator.Reconcile(default);
        await member.Reconcile(default);
        if (coordinator.Endpoint is null || member.Endpoint is null)
            throw new InvalidOperationException($"ACP did not apply issued certificates: {await coordinator.View(default)} / {await member.View(default)}");
        Require(acquired.Count == 2 && acquired.Distinct(StringComparer.OrdinalIgnoreCase).Count() == 1, "Root trust was not shared.");
        Require(member.Endpoint.TargetCertificate.MatchesHostname("console.pnt.test", allowWildcards: false, allowCommonName: false) &&
            member.EndpointFor("ftps")?.TargetCertificate.MatchesHostname("console.pnt.test", allowWildcards: false, allowCommonName: false) == false &&
            memberStorage.ReadPkiFile("/etc/pnt/pki/policy.json", default) is { Length: > 2 },
            "A coordinator-approved DNS alias was not scoped to the assigned TLS profile.");
        var expected = coordinatorStorage.ReadPkiFile("/etc/pnt/pki/root.crt", default)!;
        Require(memberStorage.ReadPkiFile("/etc/pnt/pki/root.crt", default) is { } replica && replica.SequenceEqual(expected),
            "Root did not reach the member's Storage.");
        var privateDirectory = PntPkiPrivate.DirectoryPath(coordinatorPath);
        Require(File.Exists(Path.Combine(privateDirectory, "root-ca.key")) &&
            coordinatorStorage.ReadPkiFile("/etc/pnt/pki/root-ca.key", default) is null,
            "Root key publication policy was not preserved.");
        Require(!Directory.EnumerateFiles(privateDirectory, "issuing-ca.*").Any() &&
            coordinatorStorage.ReadPkiFile("/etc/pnt/pki/issuer.crt", default) is null &&
            memberStorage.ReadPkiFile("/etc/pnt/pki/issuer.crt", default) is null,
            "PKI bootstrap created or published an intermediate authority.");
        using var root = X509Certificate2.CreateFromPem(Encoding.UTF8.GetString(expected));
        Require(root.Extensions.OfType<X509BasicConstraintsExtension>().Single() is
            { CertificateAuthority: true, HasPathLengthConstraint: true, PathLengthConstraint: 0 },
            "The root certificate permits subordinate authorities.");
        RequireDirectRoot(coordinator.Endpoint.TargetCertificate, root);
        RequireDirectRoot(member.Endpoint.TargetCertificate, root);
        RequireDirectRoot(member.EndpointFor("ftps")!.TargetCertificate, root);
        var serial = member.Endpoint!.TargetCertificate.SerialNumber;
        await coordinator.Reconcile(default);
        var list = (await coordinator.View(default)).GetProperty("certificates");
        Require(list.GetArrayLength() == 4 && list.EnumerateArray().All(certificate => certificate.GetProperty("applied").GetBoolean()) &&
            member.EndpointFor("ftps") is { } ftpsEndpoint && !ftpsEndpoint.TargetCertificate.GetPublicKey().SequenceEqual(member.Endpoint.TargetCertificate.GetPublicKey()),
            "Certificate inventory did not record the distinct ACP and FTPS certificates on both nodes.");
        coordinatorAvailable = false;
        await member.Reconcile(default);
        Require(member.Endpoint?.TargetCertificate.SerialNumber == serial, "Partition interrupted a valid cached HTTPS certificate.");
        replicaAvailable = true;
        await replicaNode.Reconcile(default);
        Require(replicaStorage.ReadPkiFile("/etc/pnt/pki/root.crt", default) is { } surviving && surviving.SequenceEqual(expected) &&
            replicaNode.Endpoint is null, "A fresh node could not retrieve the signed PKI replica without the coordinator, or issued on its own.");
        try
        {
            await replicaNode.Administer(new(PkiCommand.Request, Name: "rotate-root", Command: "compromised"), default);
            throw new InvalidOperationException("An ordinary member changed cluster PKI.");
        }
        catch (UnauthorizedAccessException) { }
        coordinatorAvailable = true;
        await coordinator.Reconcile(default);
        await replicaNode.Reconcile(default);
        Require(replicaNode.Endpoint is not null, "A returning member did not receive its service certificates.");
        Console.WriteLine("PASS: first CA bootstrap, signed CSR exchange, HTTPS and FTPS, and recovery of the signed PKI replica without the coordinator.");

        var revoked = member.Endpoint!;
        await coordinator.Administer(new(PkiCommand.Request, Name: "revoke", Target: target, Host: "acp"), default);
        await member.Reconcile(default);
        Require(member.Endpoint is null && !member.IsUsable(revoked) && member.EndpointFor("ftps") is not null,
            "An instance could still negotiate the revoked certificate or lost the independent profile.");
        var originalFingerprint = RootFingerprint(await coordinator.View(default));
        var crlPath = $"/etc/pnt/pki/crl/{originalFingerprint}.crl";
        var publishedCrl = memberStorage.ReadPkiFile(crlPath, default)!;
        var now = DateTimeOffset.UtcNow;
        Require(PntPkiCrl.Verify(publishedCrl, root, now).Contains(revoked.TargetCertificate.SerialNumber, now),
            "The root-signed leaf CRL was not replicated.");
        await coordinator.Reconcile(default);
        await member.Reconcile(default);
        Require(member.Endpoint is { } replacement && !replacement.TargetCertificate.GetPublicKey().SequenceEqual(revoked.TargetCertificate.GetPublicKey()),
            "Revoked ACP was reissued without replacing its key.");

        Require(RootFingerprint(await coordinator.View(default)) == originalFingerprint,
            "A leaf revocation changed the cluster root.");
        RequireDirectRoot(member.Endpoint!.TargetCertificate, root);
        Console.WriteLine("PASS: the root signs leaf certificates and the CRL; revoked endpoints receive a new key.");

        var priorEndpoint = member.Endpoint;
        var staged = await coordinator.Administer(new(PkiCommand.Request, Name: "rotate-root", Command: "planned"), default);
        var newRoot = RootFingerprint(staged);
        replicaAvailable = false;
        await member.Reconcile(default);
        Require(newRoot != originalFingerprint && member.Endpoint == priorEndpoint && retired.Count == 0,
            "Planned root rotation interrupted the current endpoint before replacement.");
        await coordinator.Reconcile(default);
        await member.Reconcile(default);
        Require(member.Endpoint is { } newEndpoint && newEndpoint != priorEndpoint && retired.Count == 0 &&
            priorEndpoint is not null && member.IsUsable(priorEndpoint),
            "Planned rotation did not replace the active certificate or interrupted a live connection before the old root was retired.");
        await coordinator.Reconcile(default);
        await member.Reconcile(default);
        Require(retired.Count == 0 && member.Endpoint is not null, "Planned rotation retired the root before an offline member acknowledged it.");
        replicaAvailable = true;
        await coordinator.Reconcile(default);
        await replicaNode.Reconcile(default);
        await coordinator.Reconcile(default);
        await member.Reconcile(default);
        await replicaNode.Reconcile(default);
        Require(retired.Count(value => value == originalFingerprint) == 3 && member.Endpoint is not null &&
            priorEndpoint is not null && !member.IsUsable(priorEndpoint),
            "Retirement did not reject old certificates or interrupted the replacement endpoint.");

        var emergencyOld = member.Endpoint;
        await coordinator.Administer(new(PkiCommand.Request, Name: "rotate-root", Command: "compromised"), default);
        await member.Reconcile(default);
        await replicaNode.Reconcile(default);
        Require(member.Endpoint is null && !member.IsUsable(emergencyOld!) && retired.Count(value => value == newRoot) == 3,
            "Emergency rotation retained an endpoint or trust for the compromised root.");
        await coordinator.Reconcile(default);
        await member.Reconcile(default);
        Require(member.Endpoint is not null && member.EndpointFor("ftps") is not null, "Emergency rotation did not recover both services.");
        Console.WriteLine("PASS: planned root rollover with overlap, acknowledgement-based retirement and emergency rollover.");

        static string RootFingerprint(JsonElement state) => state.GetProperty("rootFingerprint").GetString()!;

    }

    static void RequireDirectRoot(X509Certificate2 leaf, X509Certificate2 root)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(root);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        Require(chain.Build(leaf) && chain.ChainElements.Count == 2 &&
            chain.ChainElements[1].Certificate.RawData.AsSpan().SequenceEqual(root.RawData),
            "The service certificate was not signed directly by the root.");
    }

    static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
