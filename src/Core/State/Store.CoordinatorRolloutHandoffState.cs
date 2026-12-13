using System.Text.Json;

namespace Pnt.Core;

sealed partial class Store
{
    internal T WriteCoordinatorMetadata<T>(Func<Func<string, string?>, Action<string, object?>, T> apply) => Write(connection =>
    {
        using var tx = connection.BeginTransaction(deferred: false);
        string? ReadValue(string key)
        {
            using var command = connection.CreateCommand();
            command.Transaction = tx;
            command.CommandText = "SELECT v FROM meta WHERE k=$k";
            command.Parameters.AddWithValue("$k", key);
            return command.ExecuteScalar() as string;
        }
        void WriteValue(string key, object? value)
        {
            using var command = connection.CreateCommand();
            command.Transaction = tx;
            command.CommandText = value is null ? "DELETE FROM meta WHERE k=$k" :
                "INSERT INTO meta(k,v) VALUES($k,$v) ON CONFLICT(k) DO UPDATE SET v=excluded.v";
            command.Parameters.AddWithValue("$k", key);
            if (value is not null) command.Parameters.AddWithValue("$v", JsonSerializer.Serialize(value, App.Json));
            command.ExecuteNonQuery();
        }
        var result = apply(ReadValue, WriteValue);
        tx.Commit();
        return result;
    });
}
