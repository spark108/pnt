using System.Collections.Concurrent;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Pnt.Core;

namespace Pnt.Transport;

// Reuse one authenticated stream with each remote endpoint across independent routed requests.
sealed class RoutedChannels
{
    internal const string Offer = "pnt-route-channel/1";
    internal const string WarmOffer = "pnt-route-channel-warm/1";
    internal const string WarmRoute = "pnt-route-warm/1";
    const int ChannelsPerPeer = 6;
    static readonly ConcurrentDictionary<string, RoutedChannels> registered = new();
    sealed record Channel(string[] Hops, MultiplexSession Session);
    readonly ConcurrentDictionary<string, Channel> paths = new();
    readonly ConcurrentDictionary<MultiplexSession, byte> active = new();
    readonly ConcurrentDictionary<string, SemaphoreSlim> opening = new();
    readonly ConcurrentDictionary<string, SemaphoreSlim> capacity = new();
    readonly string self;
    readonly X509Certificate2 identity;
    readonly Func<Stream, string[], string, Task> dispatch;
    readonly Func<Stream, string[], IDisposable> track;
    readonly CancellationToken stop;
    int maintainingLinks;

    RoutedChannels(string self, X509Certificate2 identity, Func<Stream, string[], string, Task> dispatch,
        Func<Stream, string[], IDisposable> track, CancellationToken stop)
    {
        this.self = self;
        this.identity = identity;
        this.dispatch = dispatch;
        this.track = track;
        this.stop = stop;
    }

    internal static RoutedChannels? Find(string self) => registered.GetValueOrDefault(self);
    internal bool MaintainsDirectLinks => Volatile.Read(ref maintainingLinks) != 0;

    internal IDisposable MaintainLinks() => new DirectLinkMaintenance(this);

    sealed class DirectLinkMaintenance : IDisposable
    {
        readonly RoutedChannels owner;
        internal DirectLinkMaintenance(RoutedChannels owner)
        {
            this.owner = owner;
            Interlocked.Increment(ref owner.maintainingLinks);
        }
        public void Dispose() => Interlocked.Decrement(ref owner.maintainingLinks);
    }

    internal static void Register(string self, X509Certificate2 identity, Func<Stream, string[], string, Task> dispatch,
        Func<Stream, string[], IDisposable> track, CancellationToken stop)
    {
        if (stop.IsCancellationRequested || registered.ContainsKey(self)) return;
        var channels = new RoutedChannels(self, identity, dispatch, track, stop);
        if (registered.TryAdd(self, channels)) stop.Register(channels.Close);
    }

    internal static bool ExistingOnly(string? name) => name is WarmOffer or WarmRoute;
    internal static bool IsOffer(string? name) => name is Offer or WarmOffer;
    static string Key(string[] path, string fingerprint) => string.Join('/', path) + ':' + fingerprint;

    internal bool HasPath(string[] path, string fingerprint) =>
        paths.TryGetValue(Key(path, fingerprint), out var channel) && channel.Session.Alive;

    internal IEnumerable<string[]> PathsTo(Node target) => paths.Values.Where(channel => channel.Session.Alive &&
        channel.Session.RemoteId == target.Id && channel.Session.Fingerprint == target.Cert).Select(channel => channel.Hops);

    internal async Task<Peer> Open(string[] path, Node target, string requestId, bool existingOnly,
        Func<string?, CancellationToken, Task<Peer>> connect, CancellationToken token)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token, stop);
        var key = Key(path, target.Cert);
        if (await TryOpen(key, path, requestId, budget.Token) is { } opened) return opened;
        var gate = opening.GetOrAdd(key, _ => new(1, 1));
        await gate.WaitAsync(budget.Token);
        try
        {
            if (await TryOpen(key, path, requestId, budget.Token) is { } ready) return ready;

            var slots = Slots(target.Id);
            if (!slots.Wait(0)) return await connect(existingOnly ? WarmRoute : null, budget.Token);
            Peer? transport = null;
            SslStream? secure = null;
            var sessionOwnsSlot = false;
            try
            {
                transport = await connect(existingOnly ? WarmOffer : Offer, budget.Token);
                if (transport.RouteReady?.Name != Offer)
                {
                    var legacy = transport;
                    transport = null;
                    return legacy;
                }

                secure = PinnedStream(transport.Stream, target);
                await secure.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = "pnt-route-channel", ClientCertificates = new X509CertificateCollection { identity },
                    EnabledSslProtocols = SslProtocols.Tls13, CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                }, budget.Token);
                var raw = new Peer(secure, target.Cert, target.Id, transport.RemoteAddress, "pnt-route-channel", transport);
                secure = null;
                transport = null;
                var session = Start(raw, true, path, slots);
                sessionOwnsSlot = true;
                return await OpenStream(session, path, requestId, budget.Token);
            }
            finally
            {
                secure?.Dispose();
                transport?.Dispose();
                if (!sessionOwnsSlot) slots.Release();
            }
        }
        finally { gate.Release(); }
    }

    async Task<Peer?> TryOpen(string key, string[] path, string requestId, CancellationToken token)
    {
        if (!paths.TryGetValue(key, out var channel) || !channel.Session.Alive) return null;
        var session = channel.Session;
        try { return await OpenStream(session, path, requestId, token); }
        catch (Exception error) when (!token.IsCancellationRequested && !session.Alive && error is IOException or OperationCanceledException or ObjectDisposedException)
        { return null; }
    }

    internal async Task<bool> TryAccept(Stream stream, Message request, string[] path, Node source)
    {
        var slots = Slots(source.Id);
        if (!slots.Wait(0)) return false;

        MultiplexSession? session = null;
        using var secure = PinnedStream(stream, source);
        try
        {
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(stop);
            budget.CancelAfter(TimeSpan.FromMilliseconds(Math.Clamp(request.Deadline - App.Now, 1, 8_000)));
            await Peer.Send(stream, new Message("ready", Name: Offer, Hops: path, RequestId: request.RequestId), budget.Token);
            await secure.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = identity, ClientCertificateRequired = true,
                EnabledSslProtocols = SslProtocols.Tls13, CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            }, budget.Token);
            session = Start(new Peer(secure, source.Cert, source.Id, transport: "pnt-route-channel"), false, path.Reverse().ToArray(), slots);
            await session.Completion.WaitAsync(stop);
            return true;
        }
        finally
        {
            if (session is null) slots.Release();
            else session.Close();
        }
    }

    static SslStream PinnedStream(Stream stream, Node remote) => new(stream, true, (_, presented, _, _) =>
    {
        if (presented is null) return false;
        using var certificate = new X509Certificate2(presented);
        return Certificate.Id(certificate) == remote.Id && Certificate.Fingerprint(certificate) == remote.Cert;
    });

    MultiplexSession Start(Peer raw, bool initiator, string[] path, SemaphoreSlim slots)
    {
        var incoming = path.Reverse().ToArray();
        var key = Key(path, raw.RemoteFingerprint);
        var tracked = track(raw.Stream, path);
        var session = new MultiplexSession(raw, initiator, async stream =>
        {
            using (stream) await dispatch(stream, incoming, raw.RemoteFingerprint);
        });
        var channel = new Channel(path, session);
        active[session] = 0;
        paths.AddOrUpdate(key, channel, (_, previous) => previous.Session.Alive ? previous : channel);
        _ = session.Completion.ContinueWith(completed =>
        {
            paths.TryRemove(new KeyValuePair<string, Channel>(key, channel));
            active.TryRemove(session, out _);
            tracked.Dispose();
            slots.Release();
        }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        session.Start();
        if (stop.IsCancellationRequested) session.Close();
        return session;
    }

    static async Task<Peer> OpenStream(MultiplexSession session, string[] path, string requestId, CancellationToken token)
    {
        var stream = await session.Open(token);
        return new Peer(stream, session.Fingerprint, session.RemoteId, transport: "pnt-route-channel")
        {
            RouteReady = new Message("ready", Name: Offer, Hops: path, RequestId: requestId)
        };
    }

    SemaphoreSlim Slots(string remote) => capacity.GetOrAdd(remote, _ => new(ChannelsPerPeer, ChannelsPerPeer));

    void Close()
    {
        registered.TryRemove(new KeyValuePair<string, RoutedChannels>(self, this));
        foreach (var session in active.Keys) session.Close();
    }
}
