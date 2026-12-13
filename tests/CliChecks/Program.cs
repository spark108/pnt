using System.CommandLine;
using Pnt;

if(args is ["--encoding-sample"])
{
    System.Text.Encoding.RegisterProvider(System.Text.CodePagesEncodingProvider.Instance);
    if(OperatingSystem.IsWindows())Console.OutputEncoding=System.Text.Encoding.GetEncoding(866);
    Console.Out.Write("");
    CliOutput.Table(["Имя","Состояние"],[["Проверка",CliOutput.Status("подключён")]]);
    return;
}

static void Require(bool condition, string message)
{
    if (!condition) throw new Exception(message);
}

string[]? executed = null;
var root = CommandLine.Build(args => { executed = args; return Task.FromResult(17); });
async Task<(int Code, string Output)> Invoke(params string[] args)
{
    executed = null;
    using var output = new StringWriter();
    var code = await root.Parse(args).InvokeAsync(new InvocationConfiguration
        { Output = output, Error = output, EnableDefaultExceptionHandler = false });
    return (code, output.ToString());
}

var rootHelp = await Invoke("--help");
await Invoke("storage", "volume", "add", "blocks disk", "--limit", "200GiB", "--reserve", "10GiB", "--priority", "2");
Require(executed is ["storage", "volume", "add", "blocks disk", "--limit", "200GiB", "--reserve", "10GiB", "--priority", "2"],
    "Storage volume registration lost its path or placement limits.");
await Invoke("storage", "volume", "remove", "area-id", "--confirm");
Require(executed is ["storage", "volume", "remove", "area-id", "--confirm"], "Storage volume removal lost explicit confirmation.");
await Invoke("storage", "volume", "balance");
Require(executed is ["storage", "volume", "balance"], "Storage volume balancing status did not dispatch.");
await Invoke("storage", "volume", "balance", "most-free");
Require(executed is ["storage", "volume", "balance", "most-free"], "Storage volume balancing mode did not dispatch.");
await Invoke("storage", "mount", "general");
Require(executed is ["storage", "mount", "enable", "general"], "Explicit Storage mount did not dispatch.");
await Invoke("storage", "mount", "--area", "status");
Require(executed is ["storage", "mount", "enable", "status"], "Storage mount could not address a command-shaped area name.");
await Invoke("storage", "mount", "status");
Require(executed is ["storage", "mount", "status"], "Storage mount status lost its original dispatch.");
await Invoke("storage", "unmount", "general");
Require(executed is ["storage", "unmount", "general"], "Storage unmount did not dispatch.");
await Invoke("storage", "ls", "-lah", "-S", "-r", "--color=never", @"G:\Мои файлы");
Require(executed is ["storage", "ls", @"G:\Мои файлы", "--color", "never", "--all", "--long", "--human-readable", "--size", "--reverse"],
    "Storage ls lost combined flags, the Windows path or the color mode.");
await Invoke("storage", "ls", "-A", "-1", "--area", "system");
Require(executed is ["storage", "ls", ".", "--area", "system", "--almost-all", "--one-per-line"],
    "Storage ls did not default to the selected area's root.");
Require((await Invoke("storage", "ls", "--color=on")).Code != 17 && executed is null, "Storage ls accepted an invalid color mode.");
await Invoke("storage", "sync", "status", "--node", "0123456789abcdef", "--json");
Require(executed is ["storage", "sync", "status", "--node", "0123456789abcdef", "--json"],
    "Storage sync status lost its raw output switch or node filter.");
await Invoke("storage", "trash", "list");
Require(executed is ["storage", "trash", "list"], "Storage trash list did not dispatch with the default area.");
await Invoke("storage", "trash", "list", "--json", "--area", "archive");
Require(executed is ["storage", "trash", "list", "--area", "archive", "--json"],
    "Storage trash list lost its area or JSON switch.");
const string trashId = "b1372375-8460-4887-8260-21400c6f6ab6";
await Invoke("storage", "trash", "restore", trashId);
Require(executed is ["storage", "trash", "restore", trashId], "Storage trash restore required an alternate path.");
await Invoke("storage", "trash", "restore", trashId, "--to", "/Восстановлено/файл.txt", "--area", "archive");
Require(executed is ["storage", "trash", "restore", trashId, "--area", "archive", "--to", "/Восстановлено/файл.txt"],
    "Storage trash restore lost its destination or area.");
await Invoke("storage", "trash", "purge", trashId, "--confirm", "--area", "archive");
Require(executed is ["storage", "trash", "purge", trashId, "--area", "archive", "--confirm"],
    "Storage trash purge lost its explicit confirmation or area.");
await Invoke("storage", "trash", "empty", "--area", "archive", "--confirm");
Require(executed is ["storage", "trash", "empty", "--area", "archive", "--confirm"],
    "Storage trash empty lost its explicit confirmation or area.");
Require((await Invoke("storage", "trash", "purge", "--confirm")).Code != 17 && executed is null,
    "Storage trash purge accepted a missing item ID.");
Require((await Invoke("storage", "trash", "empty", "--to", "/elsewhere")).Code != 17 && executed is null,
    "Storage trash empty accepted a restore-only destination.");
Require((await Invoke("install", "--package", "kits/PNT Debian.tar.gz", "-r", "root@192.0.2.20")).Code == 17 &&
    executed is ["install", "-r", "root@192.0.2.20", "--package", "kits/PNT Debian.tar.gz"], "Remote installation lost the local bundle path.");
Require((await Invoke("install", "--package", "kit.tar.gz")).Code != 0 && executed is null, "Remote bundle accepted without an SSH server.");
await Invoke("vpn","server","status","0123456789abcdef");Require(executed!.SequenceEqual(new[]{"vpn","server","status","0123456789abcdef"}),"VPN server status dispatch failed");
Require((await Invoke("vpn","server","status")).Code!=0&&executed is null,"VPN server status accepted missing node");
await Invoke("vpn", "server", "Amsterdam", "split", "remove", "api.example.com", "2001:db8::/32");
Require(executed is ["vpn", "server", "Amsterdam", "split", "remove", "api.example.com", "2001:db8::/32"],
    "VPN policy remove lost the server or the address list");
Require((await Invoke("vpn", "server", "Amsterdam", "split", "enable", "invalid")).Code != 0 && executed is null, "VPN policy accepted an unknown mode");
Require((await Invoke("vpn", "server", "split", "show")).Code != 0 && executed is null, "VPN policy accepted a missing server");
foreach(var verb in new[]{"enable","disable","status"}){await Invoke("ftp",verb);Require(executed!.SequenceEqual(new[]{"ftp",verb}),"FTPS command dispatch failed");}
Require((await Invoke("ftp","enable","extra")).Code!=0&&executed is null,"FTPS accepted unknown arguments");
Require((await Invoke("pki", "status", "--json")).Code == 17 && executed is ["pki", "status", "--json"],
    "PKI status lost its JSON switch.");
Require((await Invoke("pki", "revoke", "0123456789abcdef", "ftps")).Code == 17 &&
    executed is ["pki", "revoke", "0123456789abcdef", "ftps"], "PKI revocation lost the node or profile.");
Require((await Invoke("pki", "revoke", "0123456789abcdef")).Code != 0 && executed is null,
    "PKI revocation dispatched without a profile.");
Require((await Invoke("pki", "import-crl", "obsolete.crl")).Code != 17,
    "The retired intermediate-CA CRL import was accepted.");
Require((await Invoke("pki", "rotate-root", "compromised")).Code == 17 &&
    executed is ["pki", "rotate-root", "compromised"], "PKI root rotation lost its mode.");
Require((await Invoke("pki", "rotate-root")).Code != 0 && executed is null, "PKI root rotation dispatched without a mode.");
await Invoke("tap","enable","--subnet","10.234.42.0/24");
Require(executed is ["tap","enable","--subnet","10.234.42.0/24"],"TAP enable lost the subnet.");
await Invoke("tap","status","0123456789abcdef");
Require(executed is ["tap","status","0123456789abcdef"],"TAP status lost the remote node.");
await Invoke("tap","address","0123456789abcdef","--json");
Require(executed is ["tap","address","0123456789abcdef","--json"],"TAP JSON address command lost its selector.");
await Invoke("tap","map");
Require(executed is ["tap","map"],"TAP JSON map command did not dispatch.");
Require((await Invoke("tap","restart")).Code == 17 && executed is ["tap","restart"], "TAP restart command did not dispatch.");
Require((await Invoke("tap","watch")).Code == 17 && executed is ["tap","watch"], "TAP watch did not default to the local node.");
Require((await Invoke("tap","watch","0123456789abcdef")).Code == 17 && executed is ["tap","watch","0123456789abcdef"], "TAP watch lost the selected node.");
Require((await Invoke("tap","restart","0123456789abcdef")).Code != 0 && executed is null, "TAP restart accepted a remote node.");
Require((await Invoke("tap","disable","--subnet","10.234.42.0/24")).Code != 0 && executed is null, "TAP disable accepted a subnet.");
await Invoke("node", "coordinator", "tickets", "--json");
Require(executed is ["node", "coordinator", "tickets", "--json"], "Coordinator ticket listing lost JSON output.");
await Invoke("node", "coordinator", "ticket", "resolve", "0123456789abcdef0123456789abcdef", "--note", "validated manually");
Require(executed is ["node", "coordinator", "ticket", "resolve", "0123456789abcdef0123456789abcdef", "--note", "validated manually"],
    "Coordinator ticket resolution lost its ID or note.");
Require((await Invoke("storage", "versions", "resolve", "document.txt")).Code == 17 && executed is ["storage", "versions", "resolve", "document.txt"],
    "Storage CLI did not permit resolution of identical heads without an explicit version.");
Require(rootHelp.Code == 0 && rootHelp.Output.Contains("node") && !rootHelp.Output.Contains("--servers"), "Root help must list only its commands");
var nodeHelp=await Invoke("node","--help");
Require(nodeHelp.Output.Contains("init")&&nodeHelp.Output.Contains("join")&&!nodeHelp.Output.Contains("requests"),"New node help shows member-only commands");
await Invoke("node","init","short-key");Require(executed!.SequenceEqual(new[]{"create","cluster","short-key"}),"Node init dispatch failed");
await Invoke("node","join","192.0.2.1");Require(executed!.SequenceEqual(new[]{"connect","cluster","192.0.2.1"}),"Node join dispatch failed");
await Invoke("node","join","192.0.2.1","--fingerprint",new string('A',64));
Require(executed is ["connect","cluster","192.0.2.1","--fingerprint",{ Length:64 }],"Signed join did not preserve the pinned coordinator fingerprint");
await Invoke("node","accept","0123456789abcdef","--fingerprint",new string('B',64));
Require(executed is ["cluster","accept","0123456789abcdef","--fingerprint",{ Length:64 }],"Signed approval did not preserve the candidate fingerprint");
await Invoke("node","status");Require(executed!.SequenceEqual(new[]{"node","status"}),"Unjoined node status failed");
await Invoke("node","invite","accept","token");Require(executed!.SequenceEqual(new[]{"accept","cluster","token"}),"Invite acceptance dispatch failed");
Require((await Invoke("node","init")).Code!=0&&executed is null,"Init accepted a missing key");
var freshRoot=root;
var memberRoot=CommandLine.Build(args=>{executed=args;return Task.FromResult(17);},clustered:true);
root=memberRoot;
foreach (var (group, beforeOn, beforeOff, parameters) in new (string[], string, string, string[])[]
{
    (["node", "relay"], "enable", "disable", ["target"]),
    (["proxy"], "enable", "disable", []),
    (["tap"], "enable", "disable", []),
    (["ftp"], "enable", "disable", []),
    (["web"], "enable", "disable", []),
    (["cesium"], "enable", "disable", ["123"]),
    (["vpn", "client"], "allow", "deny", ["client", "target"]),
    (["vpn", "server", "Amsterdam", "split"], "enable", "disable", [])
})
{
    var help = await Invoke([.. group, "--help"]);
    var tokens = help.Output.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
    Require(help.Code == 0 && executed is null && tokens.Contains("on") && tokens.Contains("off") &&
        !tokens.Contains(beforeOn) && !tokens.Contains(beforeOff), "Help must show on/off and hide compatibility commands: " + string.Join(' ', group));

    var onParameters = group[^1] == "split" ? new[] { "only-listed" } : parameters;
    foreach (var (entry, original, suffix) in new[] { ("on", beforeOn, onParameters), ("off", beforeOff, parameters),
        (beforeOn, beforeOn, onParameters), (beforeOff, beforeOff, parameters) })
    {
        await Invoke([.. group, entry, .. suffix]);
        Require(executed is not null && executed.SequenceEqual([.. group, original, .. suffix]),
            "Toggle dispatch changed the existing action or its operands: " + string.Join(' ', group) + " " + entry);
    }
}
await Invoke("tap", "on", "--subnet", "10.234.42.0/24");
Require(executed is ["tap", "enable", "--subnet", "10.234.42.0/24"], "TAP on lost the optional subnet");
Require((await Invoke("tap", "off", "--subnet", "10.234.42.0/24")).Code != 17 && executed is null, "TAP off accepted a subnet");
Require((await Invoke("vpn", "server", "Amsterdam", "split", "on", "invalid")).Code != 17 && executed is null,
    "VPN split on accepted an unknown mode");
await Invoke("vpn", "client", "on", "*,-aaaaaaaaaaaaaaaa", "*,-2222222222222222");
Require(executed is ["vpn", "client", "allow", "*,-aaaaaaaaaaaaaaaa", "*,-2222222222222222"], "VPN on lost the access selectors");
foreach (var (action, dispatch) in new[] { ("on", "enable"), ("off", "disable"), ("enable", "enable"),
    ("disable", "disable"), ("status", "status") })
{
    await Invoke("node", "relay", action);
    Require(executed is not null && executed.SequenceEqual(["node", "relay", dispatch]),
        "Relay without a node ID must target the current node");
    await Invoke("node", "relay", action, "target");
    Require(executed is not null && executed.SequenceEqual(["node", "relay", dispatch, "target"]),
        "The optional relay target did not reach the handler");
}
await Invoke("vpn","client","allow","*,-aaaaaaaaaaaaaaaa","*");Require(executed!.SequenceEqual(new[]{"vpn","client","allow","*,-aaaaaaaaaaaaaaaa","*"}),"Client exclusion changed in CLI parser");
await Invoke("vpn","client","allow","aaaaaaaaaaaaaaaa,bbbbbbbbbbbbbbbb","*,-2222222222222222,-3333333333333333");Require(executed![3].Contains(',')&&executed[4].Contains("-3333333333333333"),"List/exclusion arguments lost");
nodeHelp=await Invoke("node","--help");
Require(!nodeHelp.Output.Contains("init")&&!nodeHelp.Output.Contains("join")&&nodeHelp.Output.Contains("accept")&&nodeHelp.Output.Contains("list"),"Member node help must hide init/join");
foreach(var legacy in new[]{"create","accept","connect","cluster","nodes","name","identity","routes"})
{
    Require(!root.Subcommands.Any(c=>c.Name==legacy),"Legacy command still registered: "+legacy);
    Require((await Invoke(legacy)).Code!=0&&executed is null,"Legacy command executed: "+legacy);
    await Invoke(legacy,"--help");Require(executed is null,"Legacy help executed: "+legacy);
}
Require((await Invoke("nodes","other")).Code!=0&&executed is null,"Legacy nodes argument accepted");
Require((await Invoke("cluster","status")).Code!=0&&executed is null,"Legacy cluster status accepted");
await Invoke("node","status","--require-cluster");Require(executed!.SequenceEqual(new[]{"node","status","--require-cluster"}),"Cluster status check flag lost");
await Invoke("node","maintenance","start");Require(executed!.SequenceEqual(new[]{"cluster","maintenance","start"}),"Maintenance worker command failed");
await Invoke("node","coordinator","status","--json");
Require(executed is ["node","coordinator","status","--json"],"Coordinator status lost the JSON option.");
await Invoke("node","coordinator","transfer","peer");
Require(executed is ["node","coordinator","transfer","peer"],"Authority transfer lost its successor.");
await Invoke("node","coordinator","cancel-transfer");
Require(executed is ["node","coordinator","cancel-transfer"],"Cancelling a pending rollout handoff did not dispatch.");
await Invoke("node","coordinator","admin-key","set","administrator.pem");
Require(executed is ["node","coordinator","admin-key","set","administrator.pem"],"Administrator public key lost its path.");
await Invoke("node","coordinator","revoke","decision.json");
Require(executed is ["node","coordinator","revoke","decision.json"],"Administrator revocation lost its signed file.");
await Invoke("node","coordinator","recover","successor.json");
Require(executed is ["node","coordinator","recover","successor.json"],"Administrator recovery lost its signed file.");
await Invoke("node","coordinator","prune","0123456789abcdef");
Require(executed is ["node","coordinator","prune","0123456789abcdef"],"Pruning a revoked participant lost its ID.");
await Invoke("node","coordinator","place","member","upper","lower");
Require(executed is ["node","coordinator","place","member","upper","lower"],"Priority change lost its neighbors.");
var inviteHelp=await Invoke("node","invite","--help");Require(!inviteHelp.Output.Contains("accept")&&inviteHelp.Output.Contains("create"),"Member help offered joining by invite");
foreach(var (input,expected) in new (string[],string[])[]{
 (["node","list"],["nodes"]),(["node","list","other"],["nodes","other"]),
 (["node","accept","id"],["cluster","accept","id"]),(["node","reject","id"],["cluster","reject","id"]),
 (["node","requests"],["cluster","requests"]),(["node","leave"],["cluster","leave"]),
 (["node","kick","other"],["node","kick","other"]),
 (["node","remove","other"],["cluster","remove","other"]),(["node","name","Node Name"],["name","Node Name"]),
 (["node","status"],["node","status"]),(["node","identity","--fingerprint"],["identity","--fingerprint"]),
 (["node","routes","other"],["routes","other"]),(["node","invite","create","192.0.2.2"],["cluster","add","192.0.2.2"]),
 (["node","invite","revoke","id"],["cluster","invite","revoke","id"]),(["node","invite","list"],["cluster","invites"])
}){await Invoke(input);Require(executed!.SequenceEqual(expected),"Node dispatch failed: "+string.Join(' ',input));}
await Invoke("node","list","--interactive");Require(executed!.SequenceEqual(new[]{"nodes","--interactive"}),"Interactive list dispatch failed");
await Invoke("node","list","other","--interactive");Require(executed!.SequenceEqual(new[]{"nodes","other","--interactive"}),"Interactive source node lost");
Require((await Invoke("node","accept")).Code!=0&&executed is null,"Accept permitted a missing ID");
root=freshRoot;
var vpnHelp = await Invoke("vpn", "--help");
Require(vpnHelp.Code == 0 && vpnHelp.Output.Contains("client") && !vpnHelp.Output.Contains("--servers"), "VPN help must not flatten client commands");
var clientHelp = await Invoke("vpn", "client", "--help");
Require(clientHelp.Code == 0 && clientHelp.Output.Contains("handshake") && !clientHelp.Output.Contains("--listen"), "Client help must remain scoped");
var createHelp = await Invoke("vpn", "client", "create", "--help");
Require(createHelp.Code == 0 && createHelp.Output.Contains("--servers") && createHelp.Output.Contains("--out") && executed is null, "Leaf help must describe options without executing");

var count = 0;
async Task Walk(Command command, string[] path)
{
    var help = await Invoke([.. path, "--help"]);
    Require(help.Code == 0 && executed is null, "Help failed: " + string.Join(' ', path));
    count++;
    foreach (var child in command.Subcommands) await Walk(child, [.. path, child.Name]);
}
await Walk(root, []);
Require((await Invoke("vpn", "client", "create", "test")).Code != 0 && executed is null, "Missing options must not reach storage");
Require((await Invoke("forward", "add", "--listen", "node:123", "--wrong", "x")).Code != 0 && executed is null, "Unknown options must be rejected");
Require((await Invoke("cluster", "stats")).Code != 0 && executed is null, "Unknown subcommands must be rejected");
await Invoke("vpn","client","unbind","0123456789abcdef");Require(executed!.SequenceEqual(new[]{"vpn","client","unbind","0123456789abcdef"}),"Client unbind binding failed");
Require((await Invoke("vpn","client","unbind")).Code!=0&&executed is null,"Client unbind accepted missing ID");
await Invoke("vpn","client","allow","*","*");Require(executed!.SequenceEqual(new[]{"vpn","client","allow","*","*"}),"Selector arguments changed in parser");
await Invoke("node","*","reboot","-f");Require(executed!.SequenceEqual(new[]{"node","*","reboot","-f"}),"Wildcard reboot rejected");
await Invoke("vpn","client","rename","Alice","New name");Require(executed!.SequenceEqual(new[]{"vpn","client","rename","Alice","New name"}),"Client rename arguments lost");
Require((await Invoke("vpn","client","rename","Alice")).Code!=0&&executed is null,"Client rename accepted missing name");
await Invoke("vpn","client","get","Alice");Require(executed!.SequenceEqual(new[]{"vpn","client","get","Alice"}),"Client get console binding failed");
await Invoke("vpn","client","get","Alice","--out=file.pnt");Require(executed!.SequenceEqual(new[]{"vpn","client","get","Alice","--out","file.pnt"}),"Client get output binding failed");
Require((await Invoke("vpn","client","get")).Code!=0&&executed is null,"Client get accepted missing client");
Require((await Invoke("vpn","client","get","Alice","--out")).Code!=0&&executed is null,"Client get accepted missing output path");
await Invoke("vpn","status","exit-node");Require(executed!.SequenceEqual(new[]{"vpn","status","exit-node"}),"VPN status node binding failed");
Require((await Invoke("vpn","status")).Code!=0&&executed is null,"VPN status accepted missing node");
foreach(var action in new[]{"start","stop","restart"})
{
    await Invoke("vpn",action);Require(executed!.SequenceEqual(new[]{"vpn",action}),"Local VPN control failed");
    await Invoke("vpn",action,"exit-node");Require(executed!.SequenceEqual(new[]{"vpn",action,"exit-node"}),"Remote VPN control failed");
    Require((await Invoke("vpn",action,"one","two")).Code!=0&&executed is null,"VPN control accepted extra nodes");
}
await Invoke("vpn", "server", "install", "test-node");
Require(executed!.SequenceEqual(new[] { "vpn", "server", "install", "test-node" }), "VPN installer dispatch failed");
await Invoke("vpn", "server", "list");
Require(executed!.SequenceEqual(new[] { "vpn", "server", "list" }), "VPN server list dispatch failed");
await Invoke("vpn", "server", "rename", "test-node", "Нидерланды #1");
Require(executed!.SequenceEqual(new[] {"vpn","server","rename","test-node","Нидерланды #1"}),"VPN server display name binding failed");
Require((await Invoke("vpn","server","rename","test-node")).Code!=0&&executed is null,"Server rename accepted missing display name");
await Invoke("vpn", "server", "remove", "test-node");
Require(executed!.SequenceEqual(new[] { "vpn", "server", "remove", "test-node" }), "VPN server removal dispatch failed");
Require((await Invoke("vpn", "servers")).Code != 0 && executed is null, "Old VPN server command still exists");
Require((await Invoke("vpn", "add", "server", "test-node", "name")).Code != 0 && executed is null, "Old VPN registration command still exists");
await Invoke("cesium","token");Require(executed!.SequenceEqual(new[]{"cesium","token"}),"Hidden token prompt dispatch failed");
await Invoke("cesium","add","96188","Здания");Require(executed!.SequenceEqual(new[]{"cesium","add","96188","Здания"}),"Cesium dataset arguments lost");
Require((await Invoke("cesium","add")).Code!=0&&executed is null,"Cesium asset ID was optional");
Require((await Invoke("vpn", "client", "create", "test", "--out", "test.pnt", "--servers", "one,two")).Code == 17, "Command callback result was lost");
Require(executed!.SequenceEqual(new[] { "vpn", "client", "create", "test", "--servers", "one,two", "--out", "test.pnt" }), "Named options must be canonicalized for the existing handler");
var rebootId="0123456789abcdef";
foreach(var suffix in new[]{Array.Empty<string>(),new[]{"-f"}})
{
    Require((await Invoke(["node",rebootId,"reboot",..suffix])).Code==17,"Reboot command rejected");
    Require(executed!.SequenceEqual(new[]{"node",rebootId,"reboot"}.Concat(suffix)),"Reboot ID/force binding failed");
}
foreach(var invalid in new[]{new[]{"node","reboot"},new[]{"node","bad","reboot"},new[]{"node","reboot",rebootId},new[]{"node",rebootId,"reboot","--force"},new[]{"node",rebootId,"list"},new[]{"node",rebootId,"status"}})
    Require((await Invoke(invalid)).Code!=0&&executed is null,"Invalid reboot/node syntax accepted: "+string.Join(' ',invalid));
Require((await Invoke("node",rebootId,"reboot","--help")).Code==0&&executed is null,"Reboot help executed task");
foreach (var placement in new string[][]
{
    ["node", "parent", "set", "godish"], ["node", "parent", "set", "godish", "docker"], ["node", "parent", "clear"],
    ["node", "children", "add", "fastpanel2", "godish"], ["node", "children", "remove", "fastpanel2"], ["node", "children", "list"]
})
    Require((await Invoke(placement)).Code == 17 && executed!.SequenceEqual(placement), "Placement argument binding failed");
await Invoke("node","list");
Require(executed!.SequenceEqual(new[] { "nodes" }), "Omitted optional arguments must remain omitted");
await Invoke("node","list","--interactive");Require(executed!.SequenceEqual(new[]{"nodes","--interactive"}),"Interactive node-list flag became a source selector");
await Invoke("node","list","source","--interactive");Require(executed!.SequenceEqual(new[]{"nodes","source","--interactive"}),"Interactive node-list source binding failed");
await Invoke("node","list","--interactive","source");Require(executed!.SequenceEqual(new[]{"nodes","source","--interactive"}),"Flag-first interactive node list lost its source");
foreach (var (input, expected) in new (string[], string[])[]
{
    (["node", "list", "--tap"], ["nodes", "--tap"]),
    (["node", "list", "-t"], ["nodes", "--tap"]),
    (["node", "list", "-i"], ["nodes", "--interactive"]),
    (["node", "list", "-v"], ["nodes", "--version"]),
    (["node", "list", "--version"], ["nodes", "--version"]),
    (["node", "list", "-p"], ["nodes", "--priority"]),
    (["node", "list", "--priority"], ["nodes", "--priority"]),
    (["node", "list", "-p", "-t", "source", "-i", "-v"], ["nodes", "source", "--tap", "--interactive", "--version", "--priority"]),
    (["node", "list", "-v", "-t", "source", "-i"], ["nodes", "source", "--tap", "--interactive", "--version"]),
    (["node", "list", "-i", "source", "-t"], ["nodes", "source", "--tap", "--interactive"]),
    (["node", "list", "--tap", "--interactive", "source"], ["nodes", "source", "--tap", "--interactive"])
})
{
    await Invoke(input);
    Require(executed!.SequenceEqual(expected), "Option alias dispatch failed: " + string.Join(' ', input));
}
root = memberRoot;
var listHelp = await Invoke("node", "list", "--help");
Require(listHelp.Output.Contains("-t") && listHelp.Output.Contains("--tap") &&
    listHelp.Output.Contains("-i") && listHelp.Output.Contains("--interactive") &&
    listHelp.Output.Contains("-v") && listHelp.Output.Contains("--version"), "Node list help is missing option aliases: " + listHelp.Output);
Require((await Invoke("--version")).Code == 0 && executed is null, "Node list version option shadowed the root version command");
var shellHelp = await Invoke("sh", "--help");
Require(shellHelp.Output.Contains("-i") && shellHelp.Output.Contains("--interactive"), "Shell help is missing the interactive alias: " + shellHelp.Output);
root = freshRoot;
await Invoke("node","identity", "--fingerprint");
Require(executed!.SequenceEqual(new[] { "identity", "--fingerprint" }), "Boolean option binding failed");
Require((await Invoke("update")).Code == 17 && executed is ["update", "status"], "Bare update must only show status");
foreach (var action in new[] { "status", "logs", "check", "start", "prepare", "abort" })
    Require((await Invoke("update", action)).Code == 17 && executed is ["update", var verb] && verb == action,
        $"Update {action} was not dispatched to its own handler");
Require((await Invoke("update", "--check")).Code == 17 && executed is ["update", "check"], "Legacy update check must reach the read-only handler");
Require((await Invoke("update", "--check", "start")).Code != 17 && executed is null, "Update check must not start an update");
Require((await Invoke("update", "start", "--check")).Code != 17 && executed is null, "Update start must reject a conflicting check flag");
Require((await Invoke("update", "--check", "false", "start")).Code != 17 && executed is null, "An explicit check flag must not allow update start");
var updateHelp = await Invoke("update", "--help");
Require(updateHelp.Code == 0 && updateHelp.Output.Contains("prepare") && updateHelp.Output.Contains("abort") &&
    updateHelp.Output.Contains("resolve") && updateHelp.Output.Contains("logs") && executed is null,
    "Update help must show the supported actions without executing them");
Require((await Invoke("update", "resolve", "recovered-node")).Code == 17 && executed is ["update", "resolve", "recovered-node"],
    "Update resolve lost its recovered node");
foreach (var removed in new string[][] { ["node", "update", "status"], ["node", "update", "resolve", "recovered-node"],
    ["update", "announce", "revision"], ["update", "applied", "operation"], ["node", "coordinator", "export", "node", "assignment"],
    ["node", "coordinator", "migrate", "inventory"], ["node", "coordinator", "complete"], ["update", "--cold"] })
    Require((await Invoke(removed)).Code != 17 && executed is null, $"Retired command still dispatches: {string.Join(' ', removed)}");
await Invoke("install", "-r", "root@192.0.2.1");
Require(executed!.SequenceEqual(new[] { "install", "-r", "root@192.0.2.1" }), "Remote install binding failed");

await CommandLine.Run(["sh", "node", "ping", "--help", "-c", "3"], args => { executed = args; return Task.FromResult(0); });
Require(executed!.SequenceEqual(new[] { "sh", "node", "ping", "--help", "-c", "3" }), "Remote command arguments must pass through unchanged");
await CommandLine.Run(["sh", "node", "-i", "bash"], args => { executed = args; return Task.FromResult(0); });
Require(executed is ["sh", "node", "--interactive", "bash"], "Interactive shell alias was not normalized before dispatch");
await CommandLine.Run(["sh", "node", "grep", "-i", "pattern"], args => { executed = args; return Task.FromResult(0); });
Require(executed is ["sh", "node", "grep", "-i", "pattern"], "Remote command option was changed to a local shell flag");
var originalOutput = Console.Out;
try
{
    using var helpOutput = new StringWriter();
    Console.SetOut(helpOutput);
    executed = null;
    Require(await CommandLine.Run(["help", "vpn", "client", "create"], _ => { throw new Exception("Help executed a command"); }) == 0, "Help alias failed");
    Require(helpOutput.ToString().Contains("--servers"), "Help alias selected the wrong level");
    Require(await CommandLine.Run(["vpn", "client"], _ => { throw new Exception("Group executed a command"); }) == 0, "Bare groups must show help");
    Require(await CommandLine.Run(["update"], args => { executed = args; return Task.FromResult(17); }) == 17 &&
        executed is ["update", "status"], "Bare update must execute its read-only status instead of group help");
}
finally { Console.SetOut(originalOutput); }
using(var plain = new StringWriter())
{
    CliOutput.Table(["Имя","Статус"],[["узел[red]",CliOutput.Status("подключён")]],plain);
    Require(plain.ToString().Contains("Имя\tСтатус")&&plain.ToString().Contains("узел[red]\tподключён"),"Plain table must preserve literal text and column delimiters");
    Require(!plain.ToString().Contains('\u001b'),"Redirected table emitted terminal escapes");
}
Require(CliOutput.Clean("\u001b[31mname\u001b[0m\nnext\tx")=="name next x","Terminal controls in table data were not sanitized");
using(var colored = new StringWriter())
{
    var console=Spectre.Console.AnsiConsole.Create(new Spectre.Console.AnsiConsoleSettings
    {
        Out=new Spectre.Console.AnsiConsoleOutput(colored),Ansi=Spectre.Console.AnsiSupport.Yes,
        ColorSystem=Spectre.Console.ColorSystemSupport.TrueColor,Interactive=Spectre.Console.InteractionSupport.No
    });
    console.Profile.Width=80;console.Profile.Capabilities.Unicode=true;
    CliOutput.Render(console,["Имя","Состояние","Подключение"],[["узел[red]literal[/]",CliOutput.Status("подключён"),CliOutput.Mode("транспорт")]]);
    Require(colored.ToString().Contains("[red]literal[/]"),"User data was interpreted as console markup");
    Require(colored.ToString().Contains('\u001b')&&colored.ToString().Contains('╭'),"Interactive table did not render colors and borders");
    console.Profile.Width=28;
    CliOutput.Render(console,["Имя","Статус"],[["节点 с длинным именем",CliOutput.Status("неизвестно")]]);
    CliOutput.Render(console,["Пустая таблица"],[]);
}
using(var liveOutput=new StringWriter())
using(var cancellation=new CancellationTokenSource(TimeSpan.FromMilliseconds(2200)))
{
    var console=Spectre.Console.AnsiConsole.Create(new Spectre.Console.AnsiConsoleSettings{Out=new Spectre.Console.AnsiConsoleOutput(liveOutput),Ansi=Spectre.Console.AnsiSupport.Yes,Interactive=Spectre.Console.InteractionSupport.Yes});
    var frames=0;
    await CliOutput.LiveTable(["Статус"],()=>new[]{new CliCell[]{++frames==1?"update":"подключён"}},cancellation.Token,console);
    Require(frames>=2&&liveOutput.ToString().Contains("update")&&liveOutput.ToString().Contains("подключён"),"Live table did not refresh and cancel");
}
Console.WriteLine($"PASS: {count} help pages, argument validation, aliases, remote passthrough, color tables, literal data, narrow terminals and plain redirected output.");
