using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace Pnt;

internal sealed record CoordinatorEnrollmentBootstrap(string Host, string Fingerprint, Guid Nonce, string Name, string Ip);
internal sealed record CoordinatorEnrollmentIntent(Guid Nonce, string Node, string Fingerprint, string Name, string Ip,
    string Platform, bool BehindNat);
internal sealed record CoordinatorEnrollmentOffer(Guid Nonce, string Node, string Fingerprint, string Coordinator,
    string KeyHash, SignedCoordinatorConfiguration Authority, Node[] Nodes, SignedCoordinatorRevocation[] Revocations, Message Settings);
internal sealed record SignedCoordinatorEnrollmentOffer(CoordinatorEnrollmentOffer Offer, byte[] Certificate, byte[] Signature);

internal static class CoordinatorEnrollment
{
    internal const string Request = "enroll-v2";
    internal const string Pending = "enroll-pending-v2";
    internal const string Welcome = "welcome-v2";
    internal const string BootstrapKey = "bootstrap:admission";

    internal static CoordinatorEnrollmentBootstrap? Bootstrap(Store db) => db.Get(BootstrapKey) is { } value
        ? JsonSerializer.Deserialize<CoordinatorEnrollmentBootstrap>(value, App.Json) ??
            throw new InvalidDataException("Сохранённые параметры подписанного вступления недействительны.")
        : null;

    internal static void Configure(Store db, string host, string fingerprint)
    {
        if (!IPv4(host, out var address)) throw new ArgumentException("Укажите IPv4 действующего координатора PNT.");
        if (!Hex(fingerprint, 64)) throw new ArgumentException("Укажите полный SHA-256 сертификата координатора PNT.");
        var advertised = App.OwnIp;
        lock (db.EnrollmentGate)
            db.ConfigureCoordinatorEnrollment(address.ToString(), fingerprint.ToUpperInvariant(), Environment.MachineName, advertised);
    }

    internal static void Reject(Store db, X509Certificate2 cert, string node) =>
        db.RejectCoordinatorEnrollment(node, () => RequireCoordinator(db, cert));

    internal static async Task Receive(Store db, X509Certificate2 cert, Peer peer, Message request, CancellationToken token)
    {
        CoordinatorEnrollmentIntent intent;
        try
        {
            intent = request.StoreData?.Deserialize<CoordinatorEnrollmentIntent>(App.Json) ??
                throw new InvalidDataException("Некорректная заявка на подписанное вступление.");
            if (request.Id != peer.RemoteId || intent.Node != peer.RemoteId || intent.Fingerprint != peer.RemoteFingerprint ||
                intent.Nonce == Guid.Empty || intent.Name is not { Length: > 0 and <= 64 } || intent.Name.Any(char.IsControl) ||
                intent.Platform is not ("linux" or "windows") || !IPv4(intent.Ip, out var advertised))
                throw new UnauthorizedAccessException("Идентичность заявки не соответствует TLS-клиенту PNT.");
            var address = advertised.ToString();
            var observed = peer.RemoteAddress?.MapToIPv4().ToString() ?? address;
            var enrollment = new JoinRequest(intent.Node, intent.Name, address, observed, intent.Fingerprint,
                intent.Platform, App.Now, BehindNat: intent.BehindNat || Enrollment.Private(address) && address != observed,
                EnrollmentNonce: intent.Nonce);
            await db.RecordCoordinatorEnrollment(enrollment, () => HasAdmission(RequireCoordinator(db, cert), intent), token);
            await Peer.Send(peer.Stream, new Message(Pending, Id: Certificate.Id(cert), Target: intent.Node,
                RequestId: intent.Nonce.ToString("N")), token);

            for (var count = 0; count < 60; count++)
            {
                var state = RequireCoordinator(db, cert);
                var saved = db.JoinRequests().FirstOrDefault(join => join.Id == intent.Node && join.Cert == intent.Fingerprint &&
                    join.EnrollmentNonce == intent.Nonce);
                if (saved?.Status == "rejected") throw new UnauthorizedAccessException("Заявка на вступление отклонена.");
                if (HasAdmission(state, intent))
                {
                    var offer = CreateOffer(db, cert, state, intent);
                    await Peer.Send(peer.Stream, new Message(Welcome, Id: offer.Offer.Coordinator, Target: intent.Node,
                        RequestId: intent.Nonce.ToString("N"), StoreData: JsonSerializer.SerializeToElement(offer, App.Json)), token);
                    break;
                }
                if (count == 59) return;
                await Task.Delay(TimeSpan.FromSeconds(1), token);
            }
        }
        catch (Exception error) when (!token.IsCancellationRequested &&
            error is JsonException or ArgumentException or InvalidDataException or UnauthorizedAccessException or InvalidOperationException or IOException)
        {
            await Peer.Send(peer.Stream, new Message("error", Error: error.GetBaseException().Message), token);
            return;
        }
        var mux = await Peer.Read(peer.Stream, token).WaitAsync(TimeSpan.FromSeconds(10), token);
        if (mux?.Type == "mux" && mux.Id == intent.Node && !CoordinatorRevocations.Contains(db, intent.Node, intent.Fingerprint))
            await MultiplexPool.Accept(peer, Certificate.Id(cert), true);
    }

    internal static async Task Connect(Store db, X509Certificate2 cert, CoordinatorEnrollmentBootstrap bootstrap,
        int port, Action? joined, CancellationToken token)
    {
        if (bootstrap.Nonce == Guid.Empty || !Hex(bootstrap.Fingerprint, 64) || !IPv4(bootstrap.Host, out _))
            throw new InvalidDataException("Не закреплён сертификат координатора PNT для вступления.");
        using var peer = await Peer.ConnectRaw(bootstrap.Host, bootstrap.Fingerprint, cert, token, port);
        var self = Certificate.Id(cert);
        var fingerprint = Certificate.Fingerprint(cert);
        var intent = new CoordinatorEnrollmentIntent(bootstrap.Nonce, self, fingerprint, bootstrap.Name, bootstrap.Ip,
            App.Platform, Enrollment.Private(bootstrap.Ip) || !Forwarding.Interfaces().Any(item => item.Address == bootstrap.Ip));
        await Peer.Send(peer.Stream, new Message(Request, Id: self, StoreData: JsonSerializer.SerializeToElement(intent, App.Json)), token);
        var pending = await Peer.Read(peer.Stream, token).WaitAsync(TimeSpan.FromSeconds(10), token);
        if (pending?.Type != Pending || pending.Id != peer.RemoteId || pending.Target != self || pending.RequestId != intent.Nonce.ToString("N"))
            throw new IOException(pending?.Error ?? "Координатор не подтвердил подписанную заявку PNT.");
        var reply = await Peer.Read(peer.Stream, token).WaitAsync(TimeSpan.FromSeconds(70), token);
        if (reply is null) return;
        if (reply.Type != Welcome || reply.Id != peer.RemoteId || reply.Target != self || reply.RequestId != intent.Nonce.ToString("N") ||
            reply.StoreData?.Deserialize<SignedCoordinatorEnrollmentOffer>(App.Json) is not { } signed || !VerifyOffer(signed,
                bootstrap, peer.RemoteId, self, fingerprint))
            throw new IOException(reply.Error ?? "Подписанное подтверждение не соответствует заявке PNT.");

        var offer = signed.Offer;
        CoordinatorState.ImportAdmission(db, cert, offer.Authority, bootstrap.Nonce, peer.RemoteId, bootstrap.Fingerprint,
            offer.KeyHash, offer.Nodes, offer.Revocations, expectedBootstrap: bootstrap);
        joined?.Invoke();
        MultiplexPool.SetAddress(self, bootstrap.Fingerprint, bootstrap.Host);
        MergeSettings(db, offer.Settings);
        Console.WriteLine("pnt: joined signed cluster through outbound channel to " + bootstrap.Host);
        await Peer.Send(peer.Stream, new Message("mux", self, Name: "service"), token);
        var ready = await Peer.Read(peer.Stream, token).WaitAsync(TimeSpan.FromSeconds(10), token);
        if (ready?.Type == "mux-ready") await MultiplexPool.Adopt(peer, self);
    }

    static SignedCoordinatorConfiguration RequireCoordinator(Store db, X509Certificate2 cert)
    {
        var state = CoordinatorState.Load(db);
        var id = Certificate.Id(cert);
        var fingerprint = Certificate.Fingerprint(cert);
        if (state?.Configuration is not { Mode: CoordinatorState.Ready } config || config.Coordinator != id ||
            db.Get("cluster") != config.Cluster || db.Get("left") == "1" ||
            db.Self() is not { Removed: false } self || self.Id != id || self.Cert != fingerprint ||
            CoordinatorRevocations.Contains(db, self) || !config.Members.Any(member => member.Node == id && member.Fingerprint == fingerprint))
            throw new UnauthorizedAccessException("Подписанную заявку может обслужить только действующий координатор PNT.");
        if (!CoordinatorRolloutRuntime.CanRecoverCoordinator(db) ||
            CoordinatorUpdateState.Load(db) is { Phase: not CoordinatorRolloutState.Ready })
            throw new InvalidOperationException("Приём узлов приостановлен до завершения обновления PNT.");
        return state;
    }

    static bool HasAdmission(SignedCoordinatorConfiguration state, CoordinatorEnrollmentIntent intent) =>
        CoordinatorState.AcceptedEnrollmentNonce(state, intent.Node, intent.Fingerprint) == intent.Nonce &&
        state.Configuration.Members.Any(member => member.Node == intent.Node && member.Fingerprint == intent.Fingerprint);

    static SignedCoordinatorEnrollmentOffer CreateOffer(Store db, X509Certificate2 cert, SignedCoordinatorConfiguration state,
        CoordinatorEnrollmentIntent intent)
    {
        var config = state.Configuration;
        var roster = config.Members.ToDictionary(member => member.Node, member => member.Fingerprint, StringComparer.Ordinal);
        var nodes = db.Nodes().Where(node => !node.Removed && roster.GetValueOrDefault(node.Id) == node.Cert).ToArray();
        var keyHash = db.Get("key_hash");
        var revocations = CoordinatorRevocations.Load(db);
        if (nodes.Length != roster.Count || !Hex(keyHash, 64) ||
            revocations.Any(entry => entry.Decision.Node == intent.Node && entry.Decision.Fingerprint == intent.Fingerprint))
            throw new UnauthorizedAccessException("Состав кластера PNT изменился или идентичность узла отозвана.");
        var settings = new Message("enrollment-settings", config.Coordinator, Rules: db.Rules().ToArray(), Web: db.Web(),
            Cesium: db.Cesium(), Ftp: db.Ftp(), ProxyGroups: db.ProxyGroupSnapshot(), CoordinatorTapMap: CoordinatorTap.Published(db));
        var offer = new CoordinatorEnrollmentOffer(intent.Nonce, intent.Node, intent.Fingerprint, config.Coordinator,
            keyHash!, state, nodes, revocations, settings);
        if (RequireCoordinator(db, cert).Configuration.Revision != config.Revision)
            throw new IOException("Полномочия координатора изменились во время ответа на заявку. Повторите подключение.");
        return new(offer, cert.RawData, CoordinatorMigration.Sign(OfferBytes(offer), cert));
    }

    internal static bool VerifyOffer(SignedCoordinatorEnrollmentOffer value, CoordinatorEnrollmentBootstrap bootstrap,
        string coordinator, string node, string fingerprint) =>
        value.Offer is { Authority.Configuration: { Mode: CoordinatorState.Ready } config, Nodes: not null,
            Revocations: not null, Settings: { Type: "enrollment-settings" } } offer &&
        offer.Nonce == bootstrap.Nonce && offer.Node == node && offer.Fingerprint == fingerprint &&
        offer.Coordinator == coordinator && config.Coordinator == coordinator && config.Revision != Guid.Empty && Hex(config.Cluster, 32) &&
        Hex(offer.KeyHash, 64) && config.Members is { Length: > 0 } &&
        config.Members.Any(member => member is not null && member.Node == coordinator && member.Fingerprint == bootstrap.Fingerprint) &&
        CoordinatorMigration.Verify(OfferBytes(offer), coordinator, bootstrap.Fingerprint, value.Certificate, value.Signature);

    static byte[] OfferBytes(CoordinatorEnrollmentOffer offer) =>
        JsonSerializer.SerializeToUtf8Bytes(new { Purpose = "pnt-coordinator-enrollment-offer-v2", Offer = offer }, App.Json);

    static void MergeSettings(Store db, Message settings)
    {
        foreach (var rule in settings.Rules ?? []) db.Put(rule);
        if (settings.Web is { } web) db.PutWeb(web);
        if (settings.Ftp is { } ftp) db.PutFtp(ftp);
        if (settings.Cesium is { } cesium) db.PutCesium(cesium);
        db.MergeProxyGroups(settings.ProxyGroups);
        if (settings.CoordinatorTapMap is { } tap) CoordinatorTap.Accept(db, tap);
    }

    static bool Hex(string? value, int length) => value is not null && value.Length == length && value.All(char.IsAsciiHexDigit);

    static bool IPv4(string? value, out IPAddress address)
    {
        address = IPAddress.None;
        if (!IPAddress.TryParse(value, out var parsed) || parsed.AddressFamily != AddressFamily.InterNetwork) return false;
        address = parsed;
        return true;
    }
}

sealed partial class Store
{
    const long CoordinatorEnrollmentLifetime = 600_000;
    internal object EnrollmentGate { get; } = new();

    internal void ConfigureCoordinatorEnrollment(string host, string fingerprint, string name, string ip) => Write(connection =>
    {
        using var transaction = connection.BeginTransaction(deferred: false);
        if (Get("cluster") is not null) throw new IOException("Узел уже состоит в кластере.");
        var saved = CoordinatorEnrollment.Bootstrap(this);
        var config = saved is null ? new CoordinatorEnrollmentBootstrap(host, fingerprint, Guid.NewGuid(), name, ip) :
            saved with { Host = host, Fingerprint = fingerprint };
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "INSERT INTO meta(k,v) VALUES($key,$config), ('bootstrap_host',$host) ON CONFLICT(k) DO UPDATE SET v=excluded.v";
        command.Parameters.AddWithValue("$key", CoordinatorEnrollment.BootstrapKey);
        command.Parameters.AddWithValue("$config", JsonSerializer.Serialize(config, App.Json));
        command.Parameters.AddWithValue("$host", host);
        command.ExecuteNonQuery();
        transaction.Commit();
    });

    internal Task RecordCoordinatorEnrollment(JoinRequest request, Func<bool> authorizedAdmission, CancellationToken token) =>
        QueueWrite(connection =>
        {
            token.ThrowIfCancellationRequested();
            using var transaction = connection.BeginTransaction(deferred: false);
            // The callback checks the committed current authority with the writer lock held.
            if (authorizedAdmission()) return true;
            if (CoordinatorRevocations.Contains(this, request.Id, request.Cert) || Nodes().Any(node => node.Id == request.Id))
                throw new UnauthorizedAccessException("Идентичность уже использована, исключена или отозвана.");
            var requests = JoinRequests();
            var saved = requests.FirstOrDefault(join => join.Id == request.Id);
            var now = App.Now;
            var cutoff = now - CoordinatorEnrollmentLifetime;
            var current = saved is { Created: var created, EnrollmentNonce: not null } && created > cutoff;
            if (saved is not null && (saved.Cert != request.Cert || saved.Status is "rejected" or "accepted" ||
                current && (saved.EnrollmentNonce != request.EnrollmentNonce || saved.Name != request.Name ||
                    saved.Ip != request.Ip || saved.Platform != request.Platform)))
                throw new UnauthorizedAccessException("Существующая заявка на вступление закреплена за другой идентичностью или уже решена.");
            if (current) return true;
            if (requests.Count(join => join.Status == "pending" && join.EnrollmentNonce is not null && join.Created > cutoff) >= 64)
                throw new IOException("Очередь подписанных заявок на вступление заполнена.");
            SaveCoordinatorEnrollment(connection, transaction, request with { Created = now });
            transaction.Commit();
            return true;
        }, token);

    internal void RejectCoordinatorEnrollment(string node, Action authorize) => Write(connection =>
    {
        using var transaction = connection.BeginTransaction(deferred: false);
        authorize();
        var request = JoinRequests().FirstOrDefault(join => join.Id == node && join.EnrollmentNonce is not null &&
            join.Status == "pending" && join.Created > App.Now - CoordinatorEnrollmentLifetime) ??
            throw new IOException("Активная подписанная заявка на вступление не найдена.");
        SaveCoordinatorEnrollment(connection, transaction, request with { Status = "rejected" });
        transaction.Commit();
    });

    static void SaveCoordinatorEnrollment(SqliteConnection connection, SqliteTransaction transaction, JoinRequest request)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "INSERT INTO join_requests(id,json) VALUES($id,$json) ON CONFLICT(id) DO UPDATE SET json=excluded.json";
        command.Parameters.AddWithValue("$id", request.Id);
        command.Parameters.AddWithValue("$json", JsonSerializer.Serialize(request, App.Json));
        command.ExecuteNonQuery();
    }
}
