using System.Text.Json.Serialization;

namespace Pnt.Core;

record Node(string Id, string Name, string Ip, string Cert, long Version, bool Removed = false,
    bool Updating = false, long UpdatingSince = 0, bool BehindNat = false, string Platform = "linux", NodeLocation? Location = null,bool RelayEnabled=true,
    string? SoftwareRevision = null, string? AppliedRollout = null, string? SoftwareVersion = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool SupportsCoordinatedDeparture = false);

record JoinRequest(string Id, string Name, string Ip, string ObservedIp, string Cert, string Platform, long Created, string Status = "pending", bool BehindNat = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? EnrollmentNonce = null);

record Rule(string Id, string In, int InPort, string? Via, string To, int ToPort, long Version, bool Removed = false,
    string InAddress = "0.0.0.0", string? InInterface = null, string? OutAddress = null, string? OutInterface = null);

record Invite(string Id, string Secret, string Ip, long Expires, bool Used = false);

record Token(string Cluster, string Host, string Cert, string Id, string Secret);
