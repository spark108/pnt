using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Pnt.Transport;

static class Certificate
{
    public static string Fingerprint(X509Certificate2 cert) => Convert.ToHexString(SHA256.HashData(cert.RawData));
    public static string Id(X509Certificate2 cert) => Convert.ToHexString(SHA256.HashData(cert.GetPublicKey()))[..16].ToLowerInvariant();
    public static X509Certificate2 Load(string path)
    {
        if (File.Exists(path)) return LoadExisting(path);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest("CN=pnt-node", key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new System.Security.Cryptography.Oid("1.3.6.1.5.5.7.3.1"), new System.Security.Cryptography.Oid("1.3.6.1.5.5.7.3.2")], false));
        using var created = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10));
        File.WriteAllBytes(path, created.Export(X509ContentType.Pkcs12));
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.GroupWrite);
        return LoadExisting(path);
    }

    internal static X509Certificate2 LoadExisting(string path) =>
        X509CertificateLoader.LoadPkcs12FromFile(path, null, X509KeyStorageFlags.Exportable);
}

sealed class Peer : IDisposable
{
    internal const int MaxMessageBytes = 4_000_000;
    readonly TcpClient? socket;
    readonly string? fingerprint;
    readonly string? remoteId;
    readonly IPAddress? remoteAddress;
    readonly IDisposable? owner;
    public Stream Stream { get; }
    public string Transport { get; } = "tcp";
    public IPAddress? RemoteAddress => socket?.Client.RemoteEndPoint is IPEndPoint endpoint ? endpoint.Address : remoteAddress;
    public Message? RouteReady { get; set; }
    public string RemoteFingerprint => fingerprint!;
    public string RemoteId => remoteId!;
    Peer(TcpClient socket, SslStream stream,string self)
    {
        this.socket = socket;
        using var remote = new X509Certificate2(stream.RemoteCertificate!);
        fingerprint=Certificate.Fingerprint(remote);remoteId=Certificate.Id(remote);
        Stream=LinkTraffic.Wrap(stream,self,remoteId,fingerprint);
    }
    internal Peer(Stream stream, string fingerprint, string remoteId, IPAddress? remoteAddress = null, string transport = "tcp", IDisposable? owner = null)
    { Stream = stream; this.fingerprint = fingerprint; this.remoteId = remoteId; this.remoteAddress = remoteAddress; Transport = transport; this.owner = owner; }
    public void Dispose()
    {
        try { if (!QuicTransport.DisposeStream(Stream)) Stream.Dispose(); }
        finally { socket?.Dispose(); owner?.Dispose(); }
    }
    internal void EnableKeepAlive()
    {
        if(socket==null)return;
        socket.Client.SetSocketOption(SocketOptionLevel.Socket,SocketOptionName.KeepAlive,true);
        foreach(var option in new[]{(SocketOptionName.TcpKeepAliveTime,3),(SocketOptionName.TcpKeepAliveInterval,2),(SocketOptionName.TcpKeepAliveRetryCount,3)})
            try{socket.Client.SetSocketOption(SocketOptionLevel.Tcp,option.Item1,option.Item2);}catch(SocketException){}
    }

    public static async Task<Peer> Connect(string ip, string expectedFingerprint, X509Certificate2 cert, CancellationToken cancellation = default, int port = 442)
    {
        var address = MultiplexPool.Address(Certificate.Id(cert), expectedFingerprint, ip);
        return await QuicTransport.Connect(address, expectedFingerprint, cert, cancellation, port)
            ?? await MultiplexPool.Connect(address, expectedFingerprint, cert, cancellation, port);
    }

    internal static bool HasSession(string self, string fingerprint, int port = 442) =>
        QuicTransport.HasSession(self, fingerprint, port) || MultiplexPool.HasSession(self, fingerprint, port);

    internal static async Task<Peer?> OpenExisting(string self, string fingerprint, CancellationToken token, int port = 442) =>
        await QuicTransport.OpenExisting(self, fingerprint, port, token) ?? await MultiplexPool.OpenExisting(self, fingerprint, port, token);

    internal static async Task<Peer> ConnectRaw(string ip, string? expectedFingerprint, X509Certificate2 cert, CancellationToken cancellation = default, int port = 442)
    {
        var tcp = new TcpClient();
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            await tcp.ConnectAsync(ip, port, timeout.Token);
            var tls = new SslStream(tcp.GetStream(), false, (sender, presented, chain, errors) =>
                presented != null && (expectedFingerprint is null || Certificate.Fingerprint(new X509Certificate2(presented)) == expectedFingerprint));
            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "pnt-node", ClientCertificates = new X509CertificateCollection { cert },
                EnabledSslProtocols = SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            }, timeout.Token);
            return new Peer(tcp, tls,Certificate.Id(cert));
        }
        catch { tcp.Dispose(); throw; }
    }

    public static async Task<Peer> Accept(TcpClient tcp, X509Certificate2 cert)
    {
        try
        {
            var tls = new SslStream(tcp.GetStream(), false, (sender, presented, chain, errors) => presented != null);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = cert, ClientCertificateRequired = true, EnabledSslProtocols = SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            }, timeout.Token);
            return new Peer(tcp, tls,Certificate.Id(cert));
        }
        catch { tcp.Dispose(); throw; }
    }

    public static async Task Send(Stream stream, Message m, CancellationToken token = default)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(m, App.Json);
        if (bytes.Length > MaxMessageBytes) throw new Exception("Слишком большое сообщение.");
        await stream.WriteAsync(BitConverter.GetBytes(System.Net.IPAddress.HostToNetworkOrder(bytes.Length)), token);
        await stream.WriteAsync(bytes, token);
        await stream.FlushAsync(token);
    }
    public static async Task<Message?> Read(Stream stream, CancellationToken token = default)
    {
        var len = new byte[4];
        if (!await ReadExact(stream, len, token)) return null;
        var size = System.Net.IPAddress.NetworkToHostOrder(BitConverter.ToInt32(len));
        if (size is < 1 or > MaxMessageBytes) throw new Exception("Недопустимая длина сообщения.");
        var data = new byte[size];
        if (!await ReadExact(stream, data, token)) return null;
        return JsonSerializer.Deserialize<Message>(data, App.Json);
    }
    static async Task<bool> ReadExact(Stream stream, byte[] bytes, CancellationToken token)
    {
        var offset = 0;
        while (offset < bytes.Length)
        {
            var n = await stream.ReadAsync(bytes.AsMemory(offset), token);
            if (n == 0) return false;
            offset += n;
        }
        return true;
    }
}
