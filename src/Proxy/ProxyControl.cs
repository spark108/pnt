using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Pnt.Cli;
using Pnt.Cluster;
using Pnt.Core;
using Pnt.Transport;

namespace Pnt.Proxy;

record ProxyRule(string Destination, string Exit, int Priority = 1, string? Group = null);
record ProxySettings(bool Enabled, ProxyRule[] Rules);
record ProxyStatus(bool Enabled, int Active, ProxyRule[] Rules, string? Error, int? Destinations = null);
record ProxySettingsChange(string Action, string? Destination, string? Exit, bool IgnoreExisting = true);
record ProxyProof(byte[] Certificate, byte[] Signature);
record ProxyEvent(DateTimeOffset Time, string Id, string State, string Protocol, string Destination, int Port,
    string Exit, long Sent = 0, long Received = 0, string? Error = null)
{
    public override string ToString() =>
        $"{Time:u} {Id} {State} {Protocol.ToUpperInvariant()} {Destination} порт {Port} → {Exit}, отправлено {Sent} Б, принято {Received} Б" +
        (Error is null ? "" : $" · {Error}");
}

static class ProxyControl
{
    internal const string Local = "proxy-local";
    internal const string Remote = "proxy-control";
    internal const string Open = "proxy-open";
    internal const string StateKey = "proxy_settings";
    internal const string SettingsOperation = "proxy-settings";

    internal static bool ChangesSettings(string? action) =>
        action is "enable" or "disable" or "add" or "remove" or "priority-up" or "priority-down";

    internal static string[] NormalizeList(string value)
    {
        var entries = value.Split(',', StringSplitOptions.TrimEntries);
        if (entries.Any(string.IsNullOrEmpty))
            throw new ArgumentException("В списке назначений есть пустой адрес.");
        return entries.Select(Normalize).Distinct(StringComparer.Ordinal).ToArray();
    }

    internal static string Normalize(string value)
    {
        if (value.Contains('/'))
        {
            if (value.Split('/') is not [var host, var length] || !IPAddress.TryParse(host, out var address) ||
                !int.TryParse(length, NumberStyles.None, CultureInfo.InvariantCulture, out var bits) || !Usable(address))
                throw new ArgumentException("Укажите IPv4/IPv6-подсеть в формате CIDR.");
            var bytes = address.GetAddressBytes();
            if (bits < 1 || bits > bytes.Length * 8) throw new ArgumentException("Недопустимый размер подсети.");
            for (var i = 0; i < bytes.Length; i++)
                bytes[i] &= (byte)(0xff << (8 - Math.Clamp(bits - i * 8, 0, 8)));
            return bits == bytes.Length * 8 ? new IPAddress(bytes).ToString() : $"{new IPAddress(bytes)}/{bits}";
        }
        if (IPAddress.TryParse(value, out var ip))
        {
            if (!Usable(ip)) throw new ArgumentException("Укажите IPv4/IPv6-адрес ресурса.");
            return ip.ToString();
        }
        if (value.StartsWith("*.", StringComparison.Ordinal)) return "*." + NormalizeDomain(value[2..]);
        return NormalizeDomain(value);
    }

    internal static string NormalizeDomain(string value)
    {
        var domain = new IdnMapping().GetAscii(value.EndsWith('.') ? value[..^1] : value).ToLowerInvariant();
        if (domain.Length > 253 || IPAddress.TryParse(domain, out _) || Uri.CheckHostName(domain) != UriHostNameType.Dns ||
            domain.Split('.').Any(label => label.Length is < 1 or > 63 || label[0] == '-' || label[^1] == '-' ||
                label.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-')))
            throw new ArgumentException("Укажите домен, маску вида *.example.com, IP или подсеть.");
        return domain;
    }

    static bool Usable(IPAddress address) => address.AddressFamily == AddressFamily.InterNetwork ||
        address.AddressFamily == AddressFamily.InterNetworkV6 && !address.IsIPv4MappedToIPv6 && address.ScopeId == 0;

    internal static IPNetwork? Network(string destination) =>
        IPNetwork.TryParse(destination, out var network) ? network :
        IPAddress.TryParse(destination, out var address) ? new IPNetwork(address, address.GetAddressBytes().Length * 8) : null;

    internal static bool Matches(string rule, string host)
    {
        if (Network(rule) is { } network)
            return IPAddress.TryParse(host, out var address) && address.AddressFamily == network.BaseAddress.AddressFamily && network.Contains(address);
        if (!rule.StartsWith("*.", StringComparison.Ordinal)) return rule == host;
        try { return host == NormalizeDomain(host) && MatchesWildcard(rule, host); }
        catch (ArgumentException) { return false; }
    }

    internal static bool MatchesWildcard(string rule, string domain) =>
        domain.Length >= rule.Length && domain.AsSpan().EndsWith(rule.AsSpan(1), StringComparison.Ordinal);

    internal static ProxySettings Read(Store db) =>
        db.Get(StateKey) is { } stored ? JsonSerializer.Deserialize<ProxySettings>(stored, App.Json)! : new(false, []);

    internal static async Task Command(Store db, X509Certificate2 certificate, string[] args, int port = 442)
    {
        var self = Certificate.Id(certificate);
        var action = args[0];
        string? exitFilter = null;
        if (action == "list" && args.Length >= 3 && args[^2] == "--out")
        {
            exitFilter = db.Resolve(args[^1])?.Id ?? args[^1];
            args = args[..^2];
        }
        var target = action is "add" or "remove" && args.Length == 4 ? args[3] :
            action == "list" && args.Length == 2 ? args[1] : self;
        var recipient = target == self ? self : db.Resolve(target)?.Id ?? throw new ArgumentException("Узел применения правила не найден.");
        var groupRequest = action switch
        {
            "group" => GroupRequest(args, self),
            "priority-up" or "priority-down" when args[1].StartsWith("Group: ", StringComparison.OrdinalIgnoreCase) =>
                new Message(Local, self, Name: args[1][7..], Via: args[2], Target: self,
                    Command: action == "priority-up" ? "group-node-up" : "group-node-down"),
            _ => null
        };
        var destination = groupRequest is null ? action switch
        {
            "add" => string.Join(',', NormalizeList(args[1])),
            "remove" or "priority-up" or "priority-down" => Normalize(args[1]),
            _ => null
        } : null;
        var exit = destination is not null ? args[2] : null;
        if (groupRequest is null && ChangesSettings(action))
        {
            if (CoordinatorState.Load(db) is not null)
            {
                var change = new ProxySettingsChange(action, destination, exit);
                var result = await CoordinatorNodeOperations.Request(certificate, recipient, SettingsOperation,
                    JsonSerializer.SerializeToElement(change, App.Json));
                ShowStatus(result?.Deserialize<ProxyStatus>(App.Json) ?? throw new IOException("Нет состояния проксирования."), action, exitFilter);
                return;
            }
            if (recipient != self)
                throw new IOException("Изменение правил прокси другого узла требует действующего координатора PNT.");
        }
        var request = groupRequest ?? new Message(recipient == self ? Local : Remote, self, Name: destination, Target: recipient, Via: exit, Command: action);
        using var cancel = new CancellationTokenSource();
        ConsoleCancelEventHandler handler = (_, e) => { e.Cancel = true; cancel.Cancel(); };
        Console.CancelKeyPress += handler;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancel.Token);
            timeout.CancelAfter(TimeSpan.FromMinutes(3));
            using var peer = recipient == self
                ? await Peer.ConnectRaw(IPAddress.Loopback.ToString(), Certificate.Fingerprint(certificate), certificate, timeout.Token, port)
                : await new RouteTransport(db, certificate).Connect(recipient, cancellation: timeout.Token);
            if (recipient == self) await Peer.Send(peer.Stream, request, timeout.Token);
            else request = await Send(peer, request, certificate, timeout.Token);
            var reply = await Peer.Read(peer.Stream, timeout.Token);
            if (reply is null) throw new IOException($"Служба PNT на узле {recipient} закрыла соединение до ответа. Проверьте журнал службы.");
            if (reply.Error is not null) throw new IOException(reply.Error);
            if (reply.Type != "proxy-result" || reply.RequestId != request.RequestId)
                throw new IOException($"Узел PNT {recipient} вернул неожиданный ответ на команду прокси.");

            if (action == "dns-bind")
            {
                Console.Write(reply.StoreData?.GetString() ?? throw new IOException("Нет конфигурации DNS для BIND."));
                return;
            }
            if (groupRequest is not null)
            {
                var group = reply.StoreData?.Deserialize<ProxyGroup>(App.Json) ?? throw new IOException("Нет данных группы прокси.");
                ShowGroup(db, groupRequest.Command!, group);
                return;
            }
            if (action == "trace")
            {
                Console.WriteLine("Трассировка прокси запущена. Ctrl+C завершает просмотр.");
                while (await Peer.Read(peer.Stream, cancel.Token) is { Type: "proxy-event", StoreData: { } data })
                    Console.WriteLine(data.Deserialize<ProxyEvent>(App.Json));
                return;
            }
            ShowStatus(reply.StoreData?.Deserialize<ProxyStatus>(App.Json) ?? throw new IOException("Нет состояния проксирования."), action, exitFilter);
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested) { }
        catch (OperationCanceledException) { throw new IOException($"Истекло время ожидания ответа прокси от узла {recipient}."); }
        finally { Console.CancelKeyPress -= handler; }
    }

    static void ShowStatus(ProxyStatus status, string action, string? exitFilter)
    {
        if (action == "list")
        {
            var rules = status.Rules.Where(rule => exitFilter is null || rule.Exit.Equals(exitFilter, StringComparison.OrdinalIgnoreCase));
            CliOutput.Table(["Назначение", "Узел выхода", "Приоритет"], rules.Select(rule => new CliCell[]
                { rule.Destination, rule.Exit, rule.Priority.ToString(CultureInfo.InvariantCulture) }));
        }
        Console.WriteLine(status.Enabled ? $"Проксирование включено для {status.Active} маршрутов." : "Проксирование выключено.");
        if (status.Error is not null)
        {
            if (ChangesSettings(action)) throw new IOException(status.Error);
            Console.WriteLine(status.Error);
        }
    }

    static Message GroupRequest(string[] args, string self) => args switch
    {
        ["group", ("create" or "remove") and var action, var name] =>
            new(Local, self, Name: name, Command: "group-" + action),
        ["group", var name, "address", ("add" or "remove") and var action, var address] =>
            new(Local, self, Name: name, Host: address, Command: "group-address-" + action),
        ["group", var name, ("address" or "node") and var scope, "list"] =>
            new(Local, self, Name: name, Command: "group-" + scope + "-list"),
        ["group", var name, "node", ("add" or "remove") and var action, var exit, .. var target] =>
            new(Local, self, Name: name, Via: exit, Target: target.FirstOrDefault() ?? self, Command: "group-node-" + action),
        ["group", var name, "node", "priority", ("up" or "down") and var direction, var exit, .. var target] =>
            new(Local, self, Name: name, Via: exit, Target: target.FirstOrDefault() ?? self, Command: "group-node-" + direction),
        _ => throw new ArgumentException("Неверная команда группы прокси.")
    };

    static void ShowGroup(Store db, string action, ProxyGroup group)
    {
        if (action == "group-address-list")
            CliOutput.Table(["Назначение"], group.Addresses.Where(entry => !entry.Removed).OrderBy(entry => entry.Destination, StringComparer.Ordinal)
                .Select(entry => new CliCell[] { entry.Destination }));
        else if (action == "group-node-list")
        {
            var nodes = db.Nodes().ToDictionary(node => node.Id, node => node.Name);
            CliOutput.Table(["Узел применения", "Имя", "Узел выхода", "Приоритет"], group.Targets.OrderBy(target => target.Node, StringComparer.Ordinal)
                .SelectMany(target => target.Exits.Select((exit, index) => new CliCell[]
                    { target.Node, nodes.GetValueOrDefault(target.Node) ?? "", exit, (index + 1).ToString(CultureInfo.InvariantCulture) })));
        }
        else Console.WriteLine(action switch
        {
            "group-create" => $"Группа «{group.Name}» создана.",
            "group-remove" => $"Группа «{group.Name}» удалена.",
            _ => $"Настройки группы «{group.Name}» сохранены."
        });
    }

    static byte[] SignedFields(Message request) => JsonSerializer.SerializeToUtf8Bytes(
        new { request.Type, request.Id, request.Target, request.Name, request.Host, request.Port, request.Via,
            request.Command, request.RequestId, request.Deadline }, App.Json);

    internal static async Task<Message> Send(Peer peer, Message request, X509Certificate2 certificate, CancellationToken token)
    {
        request = request with { RequestId = peer.RouteReady!.RequestId, Deadline = App.Now + 30_000 };
        using var key = certificate.GetECDsaPrivateKey() ?? throw new IOException("Сертификат узла не поддерживает подпись.");
        var proof = new ProxyProof(certificate.RawData, key.SignData(SignedFields(request), HashAlgorithmName.SHA256));
        request = request with { StoreData = JsonSerializer.SerializeToElement(proof, App.Json) };
        await Peer.Send(peer.Stream, request, token);
        return request;
    }

    internal static bool Authorized(Store db, Message request)
    {
        if (request.Id is not { } origin || db.Resolve(origin) is not { } member ||
            request.Deadline <= App.Now || request.Deadline > App.Now + 60_000 || request.StoreData is not { } data) return false;
        try
        {
            if (data.Deserialize<ProxyProof>(App.Json) is not { Certificate.Length: <= 4096, Signature.Length: <= 256 } proof) return false;
            using var certificate = X509CertificateLoader.LoadCertificate(proof.Certificate);
            if (Certificate.Fingerprint(certificate) != member.Cert || Certificate.Id(certificate) != member.Id) return false;
            using var key = certificate.GetECDsaPublicKey();
            return key?.VerifyData(SignedFields(request), proof.Signature, HashAlgorithmName.SHA256) == true;
        }
        catch (Exception e) when (e is CryptographicException or JsonException) { return false; }
    }
}
