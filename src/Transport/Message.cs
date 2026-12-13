using System.Text.Json;
using System.Text.Json.Serialization;
using Pnt.Cluster;
using Pnt.Core;
using Pnt.Ftps;
using Pnt.Proxy;
using Pnt.Storage;
using Pnt.Tap;
using Pnt.Update;
using Pnt.Vpn;
using Pnt.Web;

namespace Pnt.Transport;

record Message(string Type, string? Id = null, string? Name = null, string? Ip = null, string? Cert = null,
    string? Secret = null, string? Target = null, int Port = 0, string? Via = null,
    string[]? Hops = null, Node[]? Nodes = null, Rule[]? Rules = null, string? Error = null, string? KeyHash = null,
    UpdateNotice? Update = null, PingReport[]? Pings = null, WebConfig? Web = null,
    string? Command = null, string? Output = null, bool Stderr = false, int ExitCode = 0,
    string? Host = null, double? PingMs = null, bool Interactive = false,
    string? RequestId = null, long Deadline = 0, string[][]? Routes = null, PingReport[]? Links = null,
    NodeInterface[]? Interfaces = null, string? OutAddress = null, string? OutInterface = null, string? Platform = null, bool BehindNat = false,
    VpnServer[]? VpnServers = null, VpnClient[]? VpnClients = null, string? VpnPayload = null, int ProbeCount = 0, CesiumConfig? Cesium = null,bool Force=false,string? DeviceEpoch=null,int TerminalWidth=0,int TerminalHeight=0,LinkTrafficReport[]? Traffic=null,FtpConfig? Ftp=null,FileRequest? File=null,FileReply? Files=null,Node[]? Entrypoints=null,VpnDeviceReplica[]? VpnDevices=null,VpnNotification[]? VpnNotifications=null,TapConfig? Tap=null,TapPool? TapAddresses=null,TapStatus[]? TapStatuses=null,TapOffer? TapOffer=null,int? SplitPolicyVersion=null,JsonElement? StoreData=null,ProxyGroup[]? ProxyGroups=null, UpdateNotice? Rollout=null, NodePlacement[]? NodePlacements=null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] SignedCoordinatorConfiguration? Coordinator = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] SignedCoordinatorTap? CoordinatorTapMap = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] SignedCoordinatorRevocation[]? CoordinatorRevocations = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorPartitionRelayJournal? CoordinatorPartitionRelay = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorPartitionRankBundle? CoordinatorPartitionRank = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] SignedCoordinatorTicket[]? CoordinatorTickets = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CoordinatorPartitionSettingsJournal? CoordinatorPartitionSettings = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] VpnLoadSample[]? VpnLoads = null);
