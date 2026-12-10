using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Pnt;

const string cluster = "AAF33832AB62BFCC8511B230EBED68FE";
const string otherCluster = "C227043E01232F1B216DC9D971F88069";
const string node = "6614ce7dc55a7385";
const string otherNode = "a3041f55ffbc91e9";
var fingerprint = new string('A', 64);
var otherFingerprint = new string('B', 64);
var decision = new CoordinatorRevocation(cluster, Guid.Parse("3ae6efaa-a268-45b6-b933-b85aa5aabea9"), node, fingerprint);

using var administrator = ECDsa.Create(ECCurve.NamedCurves.nistP256);
using var outsider = ECDsa.Create(ECCurve.NamedCurves.nistP256);
using var otherCurve = ECDsa.Create(ECCurve.NamedCurves.nistP384);
var administratorKey = Convert.ToBase64String(administrator.ExportSubjectPublicKeyInfo());
var outsiderKey = Convert.ToBase64String(outsider.ExportSubjectPublicKeyInfo());
var signed = CoordinatorRevocation.Sign(decision, administrator);
bool Verify(SignedCoordinatorRevocation? record, string? publicKey) =>
    CoordinatorRevocation.Verify(record, publicKey, cluster, node, fingerprint);

var wire = new JsonSerializerOptions(JsonSerializerDefaults.Web);
var restored = JsonSerializer.Deserialize<SignedCoordinatorRevocation>(JsonSerializer.Serialize(signed, wire), wire);
Assert(Verify(restored, administratorKey) && CoordinatorRevocation.ValidAdministratorKey(administratorKey),
    "An authenticated operator revocation failed after serialization.");

Assert(!Verify(null, administratorKey) && !Verify(signed, outsiderKey) &&
    !Verify(CoordinatorRevocation.Sign(decision, outsider), administratorKey), "An untrusted key or empty decision was accepted.");
Assert(!CoordinatorRevocation.Verify(signed, administratorKey, otherCluster, node, fingerprint) &&
    !CoordinatorRevocation.Verify(signed, administratorKey, cluster, otherNode, fingerprint) &&
    !CoordinatorRevocation.Verify(signed, administratorKey, cluster, node, otherFingerprint),
    "The decision was accepted for a different cluster or identity.");
var modified = new[] { decision with { Cluster = otherCluster }, decision with { Decision = Guid.NewGuid() },
    decision with { Node = otherNode }, decision with { Fingerprint = otherFingerprint } };
Assert(modified.All(value => !CoordinatorRevocation.Verify(signed with { Decision = value }, administratorKey,
    value.Cluster, value.Node, value.Fingerprint)), "The signature did not cover every decision field.");

var damaged = (byte[])signed.Signature.Clone();
damaged[0] ^= 1;
Assert(!Verify(signed with { Signature = damaged }, administratorKey) &&
    !Verify(signed with { Signature = new byte[65] }, administratorKey), "A damaged or incorrectly sized signature was accepted.");

var canonical = Encoding.UTF8.GetBytes($$"""
    {"purpose":"pnt-coordinator-revocation-v1","cluster":"{{cluster}}","decision":"{{decision.Decision:D}}","node":"{{node}}","fingerprint":"{{fingerprint}}"}
    """);
Assert(administrator.VerifyData(canonical, signed.Signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation),
    "The signed representation differs from the canonical wire format.");
var otherPurpose = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(canonical).Replace("revocation-v1", "placement-v1"));
var otherSignature = administrator.SignData(otherPurpose, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
Assert(!Verify(signed with { Signature = otherSignature }, administratorKey), "A signature for another purpose was accepted.");

var malformedKeys = new[] { null, administratorKey + "\n", new string('!', administratorKey.Length),
    Convert.ToBase64String([.. administrator.ExportSubjectPublicKeyInfo(), 0]),
    Convert.ToBase64String(administrator.ExportPkcs8PrivateKey()), Convert.ToBase64String(otherCurve.ExportSubjectPublicKeyInfo()) };
Assert(malformedKeys.All(key => !CoordinatorRevocation.ValidAdministratorKey(key) && !Verify(signed, key)),
    "A malformed, private or wrong-curve administrator key was accepted.");

RejectSign(decision with { Cluster = new string('А', 32) }, administrator);
RejectSign(decision with { Decision = Guid.Empty }, administrator);
RejectSign(decision with { Node = node.ToUpperInvariant() }, administrator);
RejectSign(decision with { Fingerprint = fingerprint.ToLowerInvariant() }, administrator);
RejectSign(decision, otherCurve);

Console.WriteLine("PASS: canonical administrator revocation, pinned key and identity, field and purpose binding, and malformed input rejection.");

static void RejectSign(CoordinatorRevocation value, ECDsa signer)
{
    try { CoordinatorRevocation.Sign(value, signer); }
    catch (ArgumentException) { return; }
    throw new Exception("The offline signer issued a noncanonical decision.");
}

static void Assert(bool condition, string message)
{
    if (!condition) throw new Exception(message);
}
