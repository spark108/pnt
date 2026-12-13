using System.Text.Json;
using Microsoft.Data.Sqlite;
using Pnt.Cluster;

namespace Pnt.Core;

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
