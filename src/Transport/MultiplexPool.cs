using System.Collections.Concurrent;
using System.Security.Cryptography.X509Certificates;

namespace Pnt.Transport;

static class MultiplexPool
{
    static readonly ConcurrentDictionary<string, MultiplexSession> sessions = new();
    static readonly ConcurrentDictionary<string, SemaphoreSlim> gates = new();
    static readonly ConcurrentDictionary<string, Func<Stream, string, string, Task>> handlers = new();
    static readonly ConcurrentDictionary<MultiplexSession, string> active = new();
    static readonly ConcurrentDictionary<string,string> addresses=new();
    static readonly ConcurrentDictionary<(string Self, string Fingerprint), byte> revoked = new();
    internal static void SetAddress(string self,string fingerprint,string address)=>addresses[Key(self,fingerprint)]=address;
    internal static void Register(string self, Func<Stream, string, string, Task> handler)
    { handlers[self] = handler; QuicTransport.Register(self, handler); }
    internal static string Address(string self, string fingerprint, string fallback) => addresses.TryGetValue(Key(self, fingerprint), out var configured) ? configured : fallback;
    internal static bool IsService(string self) => handlers.ContainsKey(self);
    static string Key(string self, string fingerprint) => self + ":" + fingerprint;
    static string EndpointKey(string self, string fingerprint, int port) =>
        Key(self, fingerprint) + (port == 442 ? "" : ":" + port);
    internal static bool IsRevoked(string self, string fingerprint) => revoked.ContainsKey((self, fingerprint));

    static void RequirePeer(string self, string fingerprint)
    {
        if (IsRevoked(self, fingerprint)) throw new IOException("Идентичность узла PNT отозвана.");
    }

    static MultiplexSession? Existing(string self, string fingerprint, int port) =>
        !IsRevoked(self, fingerprint) && sessions.TryGetValue(EndpointKey(self, fingerprint, port), out var session) && session.Alive
            ? session : null;

    internal static bool HasSession(string self, string fingerprint, int port) => Existing(self, fingerprint, port) is not null;

    internal static async Task<Peer?> OpenExisting(string self, string fingerprint, int port, CancellationToken token)
    {
        if (Existing(self, fingerprint, port) is not { } session) return null;
        try
        {
            var stream = await session.Open(token);
            return new Peer(stream, session.Fingerprint, session.RemoteId);
        }
        catch (Exception error) when (!token.IsCancellationRequested && error is IOException or OperationCanceledException or ObjectDisposedException)
        { return null; }
    }

    public static async Task<Peer> Connect(string ip, string fingerprint, X509Certificate2 cert, CancellationToken token, int port = 442)
    {
        var self = Certificate.Id(cert); var key = EndpointKey(self, fingerprint, port);
        RequirePeer(self, fingerprint);
        var gate = gates.GetOrAdd(key, _ => new SemaphoreSlim(1,1));
        await gate.WaitAsync(token);
        try
        {
            RequirePeer(self, fingerprint);
            if (!sessions.TryGetValue(key, out var session) || !session.Alive)
            {
                ip = Address(self, fingerprint, ip);
                var raw = await Peer.ConnectRaw(ip, fingerprint, cert, token, port);
                try
                {
                    RequirePeer(self, fingerprint);
                    await Peer.Send(raw.Stream, new Message("mux", self, Name: handlers.ContainsKey(self) ? "service" : "client")).WaitAsync(TimeSpan.FromSeconds(5), token);
                    var reply = await Peer.Read(raw.Stream).WaitAsync(TimeSpan.FromSeconds(5), token);
                    if (reply?.Type != "mux-ready")
                    {
                        RequirePeer(self, fingerprint);
                        raw.Dispose();
                        // Old nodes still support the original pinned TLS protocol during rollout.
                        raw = await Peer.ConnectRaw(ip, fingerprint, cert, token, port);
                        RequirePeer(self, fingerprint);
                        return raw;
                    }
                    session = Create(raw, self, true);
                    sessions[key] = session;
                    session.Start();
                }
                catch { raw.Dispose(); throw; }
            }
            var stream = await session.Open(token);
            return new Peer(stream, session.Fingerprint, session.RemoteId);
        }
        finally { gate.Release(); }
    }

    internal static async Task Accept(Peer raw, string self, bool bidirectional, int port = 442)
    {
        RequirePeer(self, raw.RemoteFingerprint);
        await Peer.Send(raw.Stream, new Message("mux-ready", self));
        var session = Create(raw, self, false);
        if (bidirectional) sessions.AddOrUpdate(EndpointKey(self, raw.RemoteFingerprint, port), session, (_, old) => old.Alive ? old : session);
        session.Start();
        await session.Completion;
    }

    internal static async Task Adopt(Peer raw,string self)
    {
        var session=Create(raw,self,true);
        sessions[Key(self,raw.RemoteFingerprint)]=session;
        session.Start();await session.Completion;
    }

    static MultiplexSession Create(Peer raw, string self, bool client)
    {
        var session = new MultiplexSession(raw, client, async stream =>
        {
            try
            {
                if (handlers.TryGetValue(self, out var handler)) await handler(stream, raw.RemoteFingerprint, raw.RemoteId);
            }
            finally { stream.Dispose(); }
        });
        active[session] = self;
        _ = session.Completion.ContinueWith(_ => active.TryRemove(session, out var ignored), TaskScheduler.Default);
        if (IsRevoked(self, session.Fingerprint))
        {
            session.Close();
            throw new IOException("Идентичность узла PNT отозвана.");
        }
        return session;
    }

    internal static void ClosePeer(string self, string fingerprint)
    {
        revoked.TryAdd((self, fingerprint), 0);
        QuicTransport.ClosePeer(self, fingerprint);
        foreach (var pair in active)
            if (pair.Value == self && pair.Key.Fingerprint == fingerprint) pair.Key.Close();
        var key = Key(self, fingerprint);
        foreach (var pair in sessions)
            if (pair.Key == key || pair.Key.StartsWith(key + ":", StringComparison.Ordinal)) sessions.TryRemove(pair);
        addresses.TryRemove(key, out _);
    }

    internal static void CloseLocal(string self)
    {
        QuicTransport.CloseLocal(self);
        foreach (var pair in active.Where(p => p.Value == self)) pair.Key.Close();
    }
}
