using System.Collections.Concurrent;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Pnt.Cluster;
using Pnt.Ftps;
using Pnt.Transport;
using Pnt.Update;
using Pnt.Vpn;
using Pnt.Web;

namespace Pnt.Core;

sealed partial class Store : IDisposable
{
    readonly string? readConnectionString;
    readonly StoreWriter? writer;
    readonly LocalStore? remote;
    Store(LocalStore remote) => this.remote = remote;

    public Store(string path)
    {
        var writeSettings = new SqliteConnectionStringBuilder { DataSource = path, Pooling = false, DefaultTimeout = 5 };
        var readSettings = new SqliteConnectionStringBuilder(writeSettings.ToString()) { Mode = SqliteOpenMode.ReadOnly, Pooling = true };
        readConnectionString = readSettings.ToString();
        var writeConnectionString = writeSettings.ToString();
        Initialize(writeConnectionString);
        writer = new StoreWriter(writeConnectionString);
    }

    static void Initialize(string connectionString)
    {
        using var c = OpenConnection(connectionString);
        using (var journal = c.CreateCommand()) { journal.CommandText = "PRAGMA journal_mode=WAL"; journal.ExecuteNonQuery(); }
        foreach (var sql in new[]
        {
            "CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,v TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS link_traffic(source TEXT NOT NULL,target TEXT NOT NULL,json TEXT NOT NULL,updated INTEGER NOT NULL,PRIMARY KEY(source,target))",
            "CREATE TABLE IF NOT EXISTS direct_links(source TEXT NOT NULL,target TEXT NOT NULL,json TEXT NOT NULL,updated INTEGER NOT NULL,PRIMARY KEY(source,target))",
            "CREATE TABLE IF NOT EXISTS nodes(id TEXT PRIMARY KEY,json TEXT NOT NULL,version INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS node_placements(id TEXT PRIMARY KEY,json TEXT NOT NULL,version INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS vpn_servers(id TEXT PRIMARY KEY,json TEXT NOT NULL,version INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS vpn_devices(client TEXT PRIMARY KEY,epoch TEXT NOT NULL,device_key TEXT,version INTEGER NOT NULL DEFAULT 0)",
            "CREATE TABLE IF NOT EXISTS vpn_clients(id TEXT PRIMARY KEY,json TEXT NOT NULL,version INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS vpn_notifications(seq INTEGER PRIMARY KEY,id TEXT NOT NULL UNIQUE,client TEXT NOT NULL,text TEXT NOT NULL,created INTEGER NOT NULL)",
            "CREATE INDEX IF NOT EXISTS vpn_notifications_client ON vpn_notifications(client,seq)",
            "CREATE TABLE IF NOT EXISTS vpn_usage_sessions(id TEXT PRIMARY KEY,client TEXT NOT NULL,started INTEGER NOT NULL,last_seen INTEGER NOT NULL,ended INTEGER NOT NULL DEFAULT 0,received INTEGER NOT NULL DEFAULT 0,sent INTEGER NOT NULL DEFAULT 0)",
            "CREATE INDEX IF NOT EXISTS vpn_usage_client ON vpn_usage_sessions(client,last_seen)",
            "CREATE TABLE IF NOT EXISTS vpn_usage_paths(session TEXT NOT NULL,mode TEXT NOT NULL,route TEXT NOT NULL,first_seen INTEGER NOT NULL,last_seen INTEGER NOT NULL,received INTEGER NOT NULL,sent INTEGER NOT NULL,PRIMARY KEY(session,mode,route))",
            "CREATE TABLE IF NOT EXISTS vpn_usage_state(client TEXT PRIMARY KEY,observed INTEGER NOT NULL,received INTEGER NOT NULL,sent INTEGER NOT NULL,session TEXT)",
            "CREATE TABLE IF NOT EXISTS rules(id TEXT PRIMARY KEY,json TEXT NOT NULL,version INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS invites(id TEXT PRIMARY KEY,json TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS join_requests(id TEXT PRIMARY KEY,json TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS pings(id TEXT PRIMARY KEY,ms REAL NOT NULL,updated INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS peer_pings(source TEXT NOT NULL,target TEXT NOT NULL,ms REAL NOT NULL,updated INTEGER NOT NULL,PRIMARY KEY(source,target))"
        }) { using var cmd = c.CreateCommand(); cmd.CommandText = sql; cmd.ExecuteNonQuery(); }
        using var columns = c.CreateCommand();
        columns.CommandText = "PRAGMA table_info(peer_pings)";
        using var reader = columns.ExecuteReader();
        var hasDirect = false;
        var hasRoute = false;
        while (reader.Read())
        {
            if (reader.GetString(1) == "direct") hasDirect = true;
            if (reader.GetString(1) == "route") hasRoute = true;
        }
        reader.Close();
        if (!hasDirect) { using var alter = c.CreateCommand(); alter.CommandText = "ALTER TABLE peer_pings ADD COLUMN direct INTEGER NOT NULL DEFAULT 0"; alter.ExecuteNonQuery(); }
        if (!hasRoute) { using var alter = c.CreateCommand(); alter.CommandText = "ALTER TABLE peer_pings ADD COLUMN route TEXT NOT NULL DEFAULT '[]'"; alter.ExecuteNonQuery(); }
        using var migration = c.BeginTransaction(deferred: false);
        using var deviceSchema = c.CreateCommand();
        deviceSchema.Transaction = migration;
        deviceSchema.CommandText = "SELECT count(*) FROM pragma_table_info('vpn_devices') WHERE name='version'";
        if ((long)deviceSchema.ExecuteScalar()! == 0)
        {
            deviceSchema.CommandText = "ALTER TABLE vpn_devices ADD COLUMN version INTEGER NOT NULL DEFAULT 0";
            deviceSchema.ExecuteNonQuery();
        }
        migration.Commit();
    }
    static SqliteConnection OpenConnection(string connectionString)
    {
        var c = new SqliteConnection(connectionString);
        try { c.Open(); return c; }
        catch { c.Dispose(); throw; }
    }

    SqliteConnection OpenRead() => OpenConnection(readConnectionString ?? throw new InvalidOperationException("Данные доступны через службу PNT."));

    Task<T> QueueWrite<T>(Func<SqliteConnection, T> operation, CancellationToken token = default) =>
        (writer ?? throw new InvalidOperationException("Запись доступна через службу PNT.")).Enqueue(operation, token);

    T Write<T>(Func<SqliteConnection, T> operation) => QueueWrite(operation).GetAwaiter().GetResult();

    void Write(Action<SqliteConnection> operation) => Write(connection =>
    {
        operation(connection);
        return true;
    });

    public void Dispose()
    {
        remote?.Dispose();
        writer?.Dispose();
        if (readConnectionString is not null)
        {
            using var c = new SqliteConnection(readConnectionString);
            SqliteConnection.ClearPool(c);
        }
    }

    sealed class StoreWriter : IDisposable
    {
        readonly BlockingCollection<Action<SqliteConnection>> pending = new(256);
        readonly Thread worker;
        int disposed;

        internal StoreWriter(string connectionString)
        {
            var connection = OpenConnection(connectionString);
            worker = new Thread(() =>
            {
                using (connection)
                    foreach (var operation in pending.GetConsumingEnumerable())
                        operation(connection);
            }) { IsBackground = true, Name = "PNT database writer" };
            worker.Start();
        }

        internal Task<T> Enqueue<T>(Func<SqliteConnection, T> operation, CancellationToken token)
        {
            var result = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
            pending.Add(connection =>
            {
                try { result.SetResult(operation(connection)); }
                catch (Exception e) { result.SetException(e); }
            }, token);
            return result.Task;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0) return;
            pending.CompleteAdding();
            worker.Join();
            pending.Dispose();
        }
    }
    public List<CachedRoute> Routes(string target) => ReadRoutes(Get("routes:" + target));
    static List<CachedRoute> ReadRoutes(string? value) => JsonSerializer.Deserialize<List<CachedRoute>>(value ?? "[]", App.Json) ?? [];
    const int RouteCacheBudgetMs = 250;

    internal void TryChangeRoutes(string target, Func<List<CachedRoute>, List<CachedRoute>> change, CancellationToken cancellation)
    {
        var deadline = App.Now + RouteCacheBudgetMs;
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        budget.CancelAfter(TimeSpan.FromMilliseconds(RouteCacheBudgetMs));
        var token = budget.Token;
        var key = "routes:" + target;
        try
        {
            token.ThrowIfCancellationRequested();
            if (remote is null)
                QueueChangeMeta(key, old => JsonSerializer.Serialize(change(ReadRoutes(old)), App.Json), token)
                    .WaitAsync(token).GetAwaiter().GetResult();
            else if (remote.TryCall<string?>(nameof(Get), token, out var old, key))
                remote.TryCall<bool>(nameof(ReplaceRoutes), token, out _, target, old, change(ReadRoutes(old)), deadline);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested && !cancellation.IsCancellationRequested) { }
    }

    public void ChangeRoutes(string target, Func<List<CachedRoute>, List<CachedRoute>> change)
    {
        var key = "routes:" + target;
        if (remote is null)
        {
            ChangeMeta(key, old => JsonSerializer.Serialize(change(ReadRoutes(old)), App.Json));
            return;
        }
        while (true)
        {
            var old = Get(key);
            if (remote.Call<bool>(nameof(ReplaceRoutes), target, old, change(ReadRoutes(old)))) return;
        }
    }

    bool ReplaceRoutes(string target, string? expected, List<CachedRoute> routes) =>
        ChangeMeta("routes:" + target, old => old == expected ? JsonSerializer.Serialize(routes, App.Json) : null);

    bool TryReplaceRoutes(string target, string? expected, List<CachedRoute> routes, long deadline)
    {
        var now = App.Now;
        if (deadline <= now || deadline > now + RouteCacheBudgetMs) return false;
        using var budget = new CancellationTokenSource(TimeSpan.FromMilliseconds(deadline - now));
        var token = budget.Token;
        try
        {
            return QueueChangeMeta("routes:" + target, old => old == expected ? JsonSerializer.Serialize(routes, App.Json) : null, token)
                .WaitAsync(token).GetAwaiter().GetResult();
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { return false; }
    }

    bool ChangeMeta(string key, Func<string?, string?> change) => QueueChangeMeta(key, change).GetAwaiter().GetResult();

    Task<bool> QueueChangeMeta(string key, Func<string?, string?> change, CancellationToken cancellation = default) => QueueWrite(c =>
    {
        cancellation.ThrowIfCancellationRequested();
        using var tx = c.BeginTransaction(deferred: false);
        using var read = c.CreateCommand(); read.Transaction = tx;
        read.CommandText = "SELECT v FROM meta WHERE k=$k"; read.Parameters.AddWithValue("$k", key);
        var value = change(read.ExecuteScalar() as string);
        if (value is null) return false;
        cancellation.ThrowIfCancellationRequested();
        using var write = c.CreateCommand(); write.Transaction = tx;
        write.CommandText = "INSERT INTO meta(k,v) VALUES($k,$v) ON CONFLICT(k) DO UPDATE SET v=excluded.v";
        write.Parameters.AddWithValue("$k", key); write.Parameters.AddWithValue("$v", value);
        write.ExecuteNonQuery();
        cancellation.ThrowIfCancellationRequested();
        tx.Commit();
        return true;
    }, cancellation);
    public void PutLink(PingReport link)
    {
        if (remote is not null) { remote.Call(nameof(PutLink), link); return; }
        if (!link.Direct || !double.IsFinite(link.Ms) || link.Ms < 0 || link.Updated < App.Now - 60_000 || link.Updated > App.Now + 60_000 ||
            Resolve(link.Source) is null || Resolve(link.Target) is null) return;
        Write(c =>
        {
            using var q = c.CreateCommand();
            q.CommandText = "INSERT INTO direct_links VALUES($s,$t,$j,$u) ON CONFLICT(source,target) DO UPDATE SET json=excluded.json,updated=excluded.updated WHERE excluded.updated>direct_links.updated";
            q.Parameters.AddWithValue("$s", link.Source); q.Parameters.AddWithValue("$t", link.Target);
            q.Parameters.AddWithValue("$j", JsonSerializer.Serialize(link, App.Json)); q.Parameters.AddWithValue("$u", link.Updated); q.ExecuteNonQuery();
        });
    }
    public List<PingReport> Links()
    {
        if (remote is not null) return remote.Call<List<PingReport>>(nameof(Links));
        using var c = OpenRead(); using var q = c.CreateCommand();
        q.CommandText = "SELECT json FROM direct_links WHERE updated>$u"; q.Parameters.AddWithValue("$u", App.Now - 45_000);
        using var reader = q.ExecuteReader(); var result = new List<PingReport>();
        while (reader.Read()) result.Add(JsonSerializer.Deserialize<PingReport>(reader.GetString(0), App.Json)!);
        return result;
    }
    internal void PutTraffic(LinkTrafficReport value)
    {
        if (remote is not null) { remote.Call(nameof(PutTraffic), value); return; }
        if(value.Source==value.Target||Resolve(value.Source) is null||Resolve(value.Target) is null||
            value.Updated<App.Now-30_000||value.Updated>App.Now+60_000||value.IntervalMs is <1000 or >30_000||
            !double.IsFinite(value.SentBytesPerSecond)||!double.IsFinite(value.ReceivedBytesPerSecond)||value.SentBytesPerSecond<0||value.ReceivedBytesPerSecond<0)return;
        Write(c =>
        {
            using var q=c.CreateCommand();
            q.CommandText="INSERT INTO link_traffic VALUES($s,$t,$j,$u) ON CONFLICT(source,target) DO UPDATE SET json=excluded.json,updated=excluded.updated WHERE excluded.updated>link_traffic.updated";
            q.Parameters.AddWithValue("$s",value.Source);q.Parameters.AddWithValue("$t",value.Target);q.Parameters.AddWithValue("$j",JsonSerializer.Serialize(value,App.Json));q.Parameters.AddWithValue("$u",value.Updated);q.ExecuteNonQuery();
        });
    }
    internal List<LinkTrafficReport> Traffic()
    {
        if (remote is not null) return remote.Call<List<LinkTrafficReport>>(nameof(Traffic));
        using var c=OpenRead();using var q=c.CreateCommand();q.CommandText="SELECT json FROM link_traffic WHERE updated>$u";q.Parameters.AddWithValue("$u",App.Now-30_000);
        using var reader=q.ExecuteReader();var result=new List<LinkTrafficReport>();
        while(reader.Read())result.Add(JsonSerializer.Deserialize<LinkTrafficReport>(reader.GetString(0),App.Json)!);
        return result;
    }
    public string? Get(string key)
    {
        if (remote is not null) return remote.Call<string?>(nameof(Get), key);
        if (ScopedMetadata(key) is { } scoped) return scoped;
        using var c = OpenRead(); using var q = c.CreateCommand();
        q.CommandText = "SELECT v FROM meta WHERE k=$k"; q.Parameters.AddWithValue("$k", key);
        return q.ExecuteScalar() as string;
    }
    public void Set(string key, string value)
    {
        if (key.StartsWith("coordinator:", StringComparison.Ordinal))
            throw new UnauthorizedAccessException("Состояние координатора изменяется только ядром PNT.");
        if (key is "tap_config" or "tap_pool")
            throw new UnauthorizedAccessException("Конфигурация TAP изменяется через управление TAP.");
        if (remote is not null) { remote.Call(nameof(Set), key, value); return; }
        Write(c =>
        {
            if (key is "web_config" or "ftp_config" or "cesium_config" or "proxy_groups" && !LegacyClusterSettings)
                throw new UnauthorizedAccessException("Общекластерные настройки изменяет координатор PNT.");
            if (key is "cluster" or "key_hash" or "self" or "left" &&
                (CoordinatorState.IsConfigured(this) || Get("cluster") is null && CoordinatorEnrollment.Bootstrap(this) is not null))
                throw new UnauthorizedAccessException("Идентичность подписанного кластера изменяет ядро PNT.");
            using var q = c.CreateCommand();
            q.CommandText = "INSERT INTO meta VALUES($k,$v) ON CONFLICT(k) DO UPDATE SET v=excluded.v";
            q.Parameters.AddWithValue("$k", key); q.Parameters.AddWithValue("$v", value); q.ExecuteNonQuery();
        });
    }
    public UpdateNotice? Update()
    {
        var json = Get("update_notice");
        return json is null ? null : JsonSerializer.Deserialize<UpdateNotice>(json, App.Json);
    }
    public void PutUpdate(UpdateNotice notice)
    {
        if (remote is not null) { remote.Call(nameof(PutUpdate), notice); return; }
        if (notice.Id is not { Length: 32 } || !notice.Id.All(Uri.IsHexDigit) || !UpdateRollout.Revision(notice.Commit) ||
            !UpdateRollout.Valid(notice.Wave)) return;
        Write(c =>
        {
            using var tx = c.BeginTransaction(deferred: false);
            using var read = c.CreateCommand(); read.Transaction = tx;
            read.CommandText = "SELECT v FROM meta WHERE k='update_notice'";
            var json = read.ExecuteScalar() as string;
            var old = json is null ? null : JsonSerializer.Deserialize<UpdateNotice>(json, App.Json);
            var addsPlacement = old is { Wave: { Parents: null } oldWave } && notice.Wave is { Parents.Count: > 0 } newWave &&
                old.Id == notice.Id && old.Commit == notice.Commit && old.Version == notice.Version &&
                oldWave.Previous == newWave.Previous && oldWave.Order.SequenceEqual(newWave.Order);
            if (!addsPlacement && old is not null && (old.Version > notice.Version || old.Version == notice.Version &&
                string.CompareOrdinal(old.Id, notice.Id) >= 0)) return;
            if (!addsPlacement && old?.Wave is not null && (notice.Wave is null || notice.Wave.Previous != old.Id &&
                UpdateRollout.Pending(old, RolloutMembers(c, tx)))) return;
            using var write = c.CreateCommand(); write.Transaction = tx;
            write.CommandText = "INSERT INTO meta(k,v) VALUES('update_notice',$notice) ON CONFLICT(k) DO UPDATE SET v=excluded.v";
            write.Parameters.AddWithValue("$notice", JsonSerializer.Serialize(notice, App.Json)); write.ExecuteNonQuery(); tx.Commit();
        });
    }
    public UpdateNotice AnnounceUpdate(string commit, UpdateWave? wave = null)
    {
        if (remote is not null) return remote.Call<UpdateNotice>(nameof(AnnounceUpdate), commit, wave);
        if (CoordinatorState.IsConfigured(this))
            throw new InvalidOperationException("Старое волновое обновление отключено в кластере с координатором.");
        if (commit.Length != 40 || !commit.All(Uri.IsHexDigit)) throw new ArgumentException("Ожидается SHA-1 коммита Git.");
        return Write(c =>
        {
            using var tx = c.BeginTransaction(deferred: false);
            using var read = c.CreateCommand(); read.Transaction = tx;
            read.CommandText = "SELECT v FROM meta WHERE k='update_notice'";
            var json = read.ExecuteScalar() as string;
            var old = json is null ? null : JsonSerializer.Deserialize<UpdateNotice>(json, App.Json);
            if (!UpdateRollout.Valid(wave)) throw new ArgumentException("Некорректный порядок обновления узлов.");
            if (old?.Wave is not null && UpdateRollout.Pending(old, RolloutMembers(c, tx)))
                throw new IOException("Текущая волна обновления ещё не завершена.");
            if (wave is not null && old?.Wave is not null) wave = wave with { Previous = old.Id };
            var notice = new UpdateNotice(Guid.NewGuid().ToString("N"), commit.ToLowerInvariant(), Math.Max(App.Now, (old?.Version ?? 0) + 1), wave);
            using var write = c.CreateCommand(); write.Transaction = tx;
            write.CommandText = "INSERT INTO meta(k,v) VALUES('update_notice',$notice),('update_applied',$id) ON CONFLICT(k) DO UPDATE SET v=excluded.v";
            write.Parameters.AddWithValue("$notice", JsonSerializer.Serialize(notice, App.Json)); write.Parameters.AddWithValue("$id", notice.Id);
            write.ExecuteNonQuery(); tx.Commit(); return notice;
        });
    }
    static Dictionary<string, Node> RolloutMembers(SqliteConnection connection, SqliteTransaction transaction)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "SELECT json FROM nodes";
        using var rows = command.ExecuteReader();
        var nodes = new Dictionary<string, Node>(StringComparer.Ordinal);
        while (rows.Read())
        {
            var node = JsonSerializer.Deserialize<Node>(rows.GetString(0), App.Json)!;
            nodes.Add(node.Id, node);
        }
        return nodes;
    }
    public FtpConfig? Ftp()=>JsonSerializer.Deserialize<FtpConfig>(Get("ftp_config")??"null",App.Json);
    public void PutFtp(FtpConfig value)
    {
        if (remote is not null) { remote.Call(nameof(PutFtp), value); return; }
        if (RouteSetting(CoordinatorClusterSettings.Ftp, "", Ftp(), value)) return;
        if(value.Id.Length!=32||!value.Id.All(Uri.IsHexDigit)||value.Version<=0)return;
        Write(c =>
        {
            RequireLegacyClusterSettings();
            using var tx=c.BeginTransaction(deferred:false);
            using var read=c.CreateCommand();read.Transaction=tx;read.CommandText="SELECT v FROM meta WHERE k='ftp_config'";
            var old=JsonSerializer.Deserialize<FtpConfig>(read.ExecuteScalar() as string??"null",App.Json);
            if(old is not null&&(old.Version>value.Version||old.Version==value.Version&&string.CompareOrdinal(old.Id,value.Id)>=0))return;
            using var write=c.CreateCommand();write.Transaction=tx;write.CommandText="INSERT INTO meta VALUES('ftp_config',$v) ON CONFLICT(k) DO UPDATE SET v=excluded.v";write.Parameters.AddWithValue("$v",JsonSerializer.Serialize(value,App.Json));write.ExecuteNonQuery();tx.Commit();
        });
    }
    internal string[] FtpUploads()
    {
        if (remote is not null) return remote.Call<string[]>(nameof(FtpUploads));
        using var c=OpenRead();using var q=c.CreateCommand();q.CommandText="SELECT v FROM meta WHERE k LIKE 'ftp_upload:%'";using var r=q.ExecuteReader();var result=new List<string>();while(r.Read())result.Add(r.GetString(0));return result.ToArray();
    }
    internal void RemoveFtpUpload(string id)
    {
        if (remote is not null) { remote.Call(nameof(RemoveFtpUpload), id); return; }
        Write(c =>
        {
            using var q = c.CreateCommand();
            q.CommandText = "DELETE FROM meta WHERE k=$k";
            q.Parameters.AddWithValue("$k", "ftp_upload:" + id);
            q.ExecuteNonQuery();
        });
    }
    public WebConfig? Web()
    {
        var json = Get("web_config");
        return json is null ? null : JsonSerializer.Deserialize<WebConfig>(json, App.Json);
    }
    public CesiumConfig? Cesium()=>JsonSerializer.Deserialize<CesiumConfig>(Get("cesium_config")??"null",App.Json);
    public void ChangeCesium(Func<CesiumConfig?,CesiumConfig?> change)
    {
        const string key = "cesium_config";
        CesiumConfig? Changed(string? old) => change(JsonSerializer.Deserialize<CesiumConfig>(old ?? "null", App.Json));
        if (remote is null)
        {
            var previous = Get(key);
            if (!LegacyClusterSettings)
            {
                if (Changed(previous) is { } value) ReplaceCesium(previous, value);
                return;
            }
            ChangeMeta(key, old =>
            {
                RequireLegacyClusterSettings();
                return Changed(old) is { } value ? SerializeCesium(value) : null;
            });
            return;
        }
        while (true)
        {
            var old = Get(key);
            var value = Changed(old);
            if (value is null || remote.Call<bool>(nameof(ReplaceCesium), old, value)) return;
        }
    }

    bool ReplaceCesium(string? expected, CesiumConfig value)
    {
        var old = Get("cesium_config");
        if (old != expected) return false;
        if (RouteSetting(CoordinatorClusterSettings.Cesium, "", JsonSerializer.Deserialize<CesiumConfig>(old ?? "null", App.Json), value)) return true;
        return ChangeMeta("cesium_config", previous =>
        {
            RequireLegacyClusterSettings();
            return previous == expected ? SerializeCesium(value) : null;
        });
    }

    static string SerializeCesium(CesiumConfig value) => CesiumControl.Valid(value)
        ? JsonSerializer.Serialize(value, App.Json)
        : throw new ArgumentException("Некорректная конфигурация Cesium.");
    public void PutCesium(CesiumConfig value)
    {
        if (remote is not null) { remote.Call(nameof(PutCesium), value); return; }
        if(!CesiumControl.Valid(value))return;
        ChangeCesium(old=>old is not null&&(old.Version>value.Version||old.Version==value.Version&&string.CompareOrdinal(old.Id,value.Id)>=0)?null:value);
    }
    public void PutWeb(WebConfig config)
    {
        if (remote is not null) { remote.Call(nameof(PutWeb), config); return; }
        if (RouteSetting(CoordinatorClusterSettings.Web, "", Web(), config)) return;
        if (config.Id.Length != 32 || !config.Id.All(Uri.IsHexDigit) ||
            (config.Enabled && (config.Salt.Length != 64 || config.Hash.Length != 64 ||
                !config.Salt.All(Uri.IsHexDigit) || !config.Hash.All(Uri.IsHexDigit))) ||
            (!config.Enabled && (config.Salt.Length != 0 || config.Hash.Length != 0))) return;
        ChangeMeta("web_config", previous =>
        {
            RequireLegacyClusterSettings();
            var old = JsonSerializer.Deserialize<WebConfig>(previous ?? "null", App.Json);
            return old is not null && (old.Version > config.Version ||
                old.Version == config.Version && string.CompareOrdinal(old.Id, config.Id) >= 0)
                ? null : JsonSerializer.Serialize(config, App.Json);
        });
    }
    public void Put(Node value)
    {
        if (remote is not null) { remote.Call(nameof(Node), value); return; }
        Write(c =>
        {
            var old = Find<Node>("nodes", value.Id);
            if (Get("cluster") is null && CoordinatorEnrollment.Bootstrap(this) is not null)
                throw new UnauthorizedAccessException("Ожидается подписанное назначение от координатора PNT.");
            if (CoordinatorState.LoadConfiguration(this) is { } signed)
            {
                if (old is null || old.Removed != value.Removed || old.Cert != value.Cert ||
                    signed.Members.FirstOrDefault(member => member.Node == value.Id && member.Fingerprint == value.Cert) is not { } member)
                    throw new UnauthorizedAccessException("Состав узлов меняется только через подписанную конфигурацию координатора PNT.");
                value = value with { RelayEnabled = member.RelayEnabled ?? old.RelayEnabled };
            }
            if (old?.Removed == true && !value.Removed) return;
            if (old?.Removed == false && value.Removed && value.Version <= old.Version) value = value with { Version = old.Version + 1 };
            Upsert(c, "nodes", value.Id, value.Version, JsonSerializer.Serialize(value, App.Json));
        });
    }

    internal Node ChangeOwnNode(Func<Node, Node> change)
    {
        if (remote is not null) throw new UnauthorizedAccessException("Локальное состояние узла меняет служба PNT.");
        return Write(connection =>
        {
            if (Get("left") == "1" || Self() is not { Removed: false } current || CoordinatorRevocations.Contains(this, current))
                throw new UnauthorizedAccessException("Узел не состоит в активном кластере PNT.");
            var next = change(current);
            if (next.Id != current.Id || next.Cert != current.Cert || next.Removed != current.Removed || next.RelayEnabled != current.RelayEnabled)
                throw new UnauthorizedAccessException("Операция не может менять подписанные свойства участника PNT.");
            if (next == current) return current;
            next = next with { Version = Math.Max(App.Now, current.Version + 1) };
            Upsert(connection, "nodes", current.Id, next.Version, JsonSerializer.Serialize(next, App.Json));
            return next;
        });
    }
    public void Put(Rule value)
    {
        if (remote is not null) { remote.Call(nameof(Rule), value); return; }
        if (RouteSetting(CoordinatorClusterSettings.Forward, value.Id, Rules().FirstOrDefault(rule => rule.Id == value.Id), value)) return;
        Write(c =>
        {
            RequireLegacyClusterSettings();
            var old = Find<Rule>("rules", value.Id);
            if (old?.Removed == true && !value.Removed) return;
            if (old?.Removed == false && value.Removed && value.Version <= old.Version) value = value with { Version = old.Version + 1 };
            Upsert(c, "rules", value.Id, value.Version, JsonSerializer.Serialize(value, App.Json));
        });
    }
    static void Upsert(SqliteConnection c, string table, string id, long version, string json)
    {
        using var q = c.CreateCommand();
        q.CommandText = UpsertSql(table);
        q.Parameters.AddWithValue("$id", id); q.Parameters.AddWithValue("$json", json); q.Parameters.AddWithValue("$version", version); q.ExecuteNonQuery();
    }
    static string UpsertSql(string table) => $"INSERT INTO {table}(id,json,version) VALUES($id,$json,$version) ON CONFLICT(id) DO UPDATE SET json=excluded.json,version=excluded.version WHERE (excluded.version > {table}.version OR (json_extract(excluded.json,'$.removed')=1 AND json_extract({table}.json,'$.removed')=0)) AND NOT (json_extract({table}.json,'$.removed')=1 AND json_extract(excluded.json,'$.removed')=0)";

    T? Find<T>(string table, string id)
    {
        using var c = OpenRead(); using var q = c.CreateCommand();
        q.CommandText = $"SELECT json FROM {table} WHERE id=$id"; q.Parameters.AddWithValue("$id", id);
        return q.ExecuteScalar() is string json ? JsonSerializer.Deserialize<T>(json, App.Json) : default;
    }

    List<T> All<T>(string table)
    {
        using var c = OpenRead(); using var q = c.CreateCommand(); q.CommandText = $"SELECT json FROM {table}";
        using var reader = q.ExecuteReader(); var result = new List<T>();
        while (reader.Read()) { var item = JsonSerializer.Deserialize<T>(reader.GetString(0), App.Json); if (item != null) result.Add(item); }
        return result;
    }
    public List<Node> Nodes()
    {
        if (remote is not null) return remote.Call<List<Node>>(nameof(Nodes));
        var nodes = All<Node>("nodes");
        var roster = CoordinatorState.LoadConfiguration(this)?.Members;
        if (roster is null || roster[0].RelayEnabled is null) return nodes;
        var byId = roster.ToDictionary(member => member.Node, StringComparer.Ordinal);
        var partition = CoordinatorPartitionEdits.Active(this);
        var overlay = partition?.Operations.GroupBy(item => item.Operation.Node, StringComparer.Ordinal)
            .ToDictionary(items => items.Key, items => items.Last().Operation.Enabled, StringComparer.Ordinal);
        return nodes.Select(node => ProjectRelay(node, byId.GetValueOrDefault(node.Id),
            overlay is not null && overlay.TryGetValue(node.Id, out var enabled) ? enabled : null)).ToList();
    }

    static Node ProjectRelay(Node node, CoordinatorMember? member, bool? fromPartition)
    {
        if (member is not { RelayEnabled: { } approved } || member.Fingerprint != node.Cert) return node;
        var enabled = fromPartition ?? approved;
        return enabled != node.RelayEnabled ? node with { RelayEnabled = enabled } : node;
    }

    Node ProjectRelay(Node node, CoordinatorMember? member)
    {
        var overlay = member?.RelayEnabled is null ? null : CoordinatorPartitionEdits.Active(this)?.Operations;
        return ProjectRelay(node, member, overlay?.LastOrDefault(item => item.Operation.Node == node.Id)?.Operation.Enabled);
    }
    public List<VpnServer> VpnServers() => remote is null ? ClusterRows<VpnServer>("vpn_servers", CoordinatorClusterSettings.VpnServer) : remote.Call<List<VpnServer>>(nameof(VpnServers));
    internal VpnDeviceReplica[] VpnDeviceSnapshot()
    {
        if (remote is not null) return remote.Call<VpnDeviceReplica[]>(nameof(VpnDeviceSnapshot));
        using var c = OpenRead();
        using var command = c.CreateCommand();
        command.CommandText = """
            SELECT c.id, json_extract(c.json,'$.cert'), coalesce(d.epoch,''), d.device_key, coalesce(d.version,0)
            FROM vpn_clients c LEFT JOIN vpn_devices d ON d.client=c.id
            WHERE coalesce(json_extract(c.json,'$.removed'),0)=0
              AND (d.client IS NOT NULL OR json_extract(c.json,'$.deviceAuthority')=(SELECT v FROM meta WHERE k='self'))
            """;
        using var reader = command.ExecuteReader();
        var replicas = new List<VpnDeviceReplica>();
        while (reader.Read())
            replicas.Add(new(reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.IsDBNull(3) ? null : reader.GetString(3), reader.GetInt64(4)));
        return replicas.ToArray();
    }

    internal bool HasDeviceEpoch(string client, string? epoch)
    {
        if (remote is not null) return remote.Call<bool>(nameof(HasDeviceEpoch), client, epoch);
        using var c = OpenRead();
        using var command = c.CreateCommand();
        command.CommandText = "SELECT epoch FROM vpn_devices WHERE client=$id AND device_key IS NOT NULL";
        command.Parameters.AddWithValue("$id", client);
        return command.ExecuteScalar() is string current && current == epoch;
    }

    internal VpnDeviceState DeviceAccess(string client,string? key,string action,bool allowMissing=true)
    {
        if (remote is not null) return remote.Call<VpnDeviceState>(nameof(DeviceAccess), client, key, action, allowMissing);
        return Write(c =>
        {
            if (action is "bind-device" or "unbind-device") VpnControl.DemandRuntimeAvailable(this);
            using var tx=c.BeginTransaction(deferred:false);
            using var read=c.CreateCommand();read.Transaction=tx;
            read.CommandText="SELECT epoch,device_key,version FROM vpn_devices WHERE client=$id";read.Parameters.AddWithValue("$id",client);
            VpnDeviceState state;
            long version;
            using(var reader=read.ExecuteReader())
            {
                var found=reader.Read();
                if(!found&&!allowMissing&&action!="unbind-device")throw new IOException("Состояние привязки клиента ещё не получено от кластера.");
                state=found?new(reader.GetString(0),reader.IsDBNull(1)?null:reader.GetString(1)):new("",null);
                version=found?reader.GetInt64(2):0;
            }
            var previous=state;
            if(action=="unbind-device")state=new(Guid.NewGuid().ToString("N"),null);
            else if(action!="state-device")
            {
                if(key is null)throw new UnauthorizedAccessException("Нет ключа устройства.");
                if(state.Key is not null&&state.Key!=key)throw new UnauthorizedAccessException("Конфигурация привязана к другому устройству.");
                if(action=="bind-device"&&state.Key is null)state=new(Guid.NewGuid().ToString("N"),key);
                else if(action=="check-device"&&state.Key is null)throw new UnauthorizedAccessException("Устройство ещё не привязано: сначала подключитесь.");
                else if(action is not ("bind-device" or "check-device" or "catalog-device" or "state-device"))throw new ArgumentException("Неизвестная операция привязки.");
            }
            if(state!=previous)
            {
                using var write=c.CreateCommand();write.Transaction=tx;
                write.CommandText="INSERT INTO vpn_devices(client,epoch,device_key,version) VALUES($id,$epoch,$key,$version) ON CONFLICT(client) DO UPDATE SET epoch=excluded.epoch,device_key=excluded.device_key,version=excluded.version";
                write.Parameters.AddWithValue("$id",client);write.Parameters.AddWithValue("$epoch",state.Epoch);write.Parameters.AddWithValue("$key",(object?)state.Key??DBNull.Value);
                write.Parameters.AddWithValue("$version",checked(version+1));write.ExecuteNonQuery();
            }
            tx.Commit();return state;
        });
    }
    public List<VpnClient> VpnClients() => remote is null ? ClusterRows<VpnClient>("vpn_clients", CoordinatorClusterSettings.VpnClient) : remote.Call<List<VpnClient>>(nameof(VpnClients));
    public void PutVpn(VpnServer value)
    {
        if (remote is not null) { remote.Call(nameof(VpnServer), value); return; }
        if (!LegacyClusterSettings)
        {
            var old = VpnServers().FirstOrDefault(server => server.Id == value.Id);
            RouteSetting(CoordinatorClusterSettings.VpnServer, value.Id, old, value with { SplitPolicy = value.SplitPolicy ?? old?.SplitPolicy });
            return;
        }
        Write(c =>
        {
            RequireLegacyClusterSettings();
            using var q=c.CreateCommand();
            q.CommandText=VpnServerSql;
            q.Parameters.AddWithValue("$id",value.Id);q.Parameters.AddWithValue("$json",JsonSerializer.Serialize(value,App.Json));q.Parameters.AddWithValue("$version",value.Version);q.ExecuteNonQuery();
        });
    }
    const string VpnClientSql = "INSERT INTO vpn_clients(id,json,version) VALUES($id,$json,$version) ON CONFLICT(id) DO UPDATE SET json=CASE WHEN json_extract(vpn_clients.json,'$.cert')=json_extract(excluded.json,'$.cert') THEN json_set(excluded.json,'$.protectedIdentity',coalesce(json_extract(excluded.json,'$.protectedIdentity'),json_extract(vpn_clients.json,'$.protectedIdentity')),'$.deviceAuthority',coalesce(json_extract(vpn_clients.json,'$.deviceAuthority'),json_extract(excluded.json,'$.deviceAuthority'))) ELSE excluded.json END,version=excluded.version WHERE (excluded.version>vpn_clients.version OR (json_extract(excluded.json,'$.removed')=1 AND json_extract(vpn_clients.json,'$.removed')=0)) AND NOT (json_extract(vpn_clients.json,'$.removed')=1 AND json_extract(excluded.json,'$.removed')=0)";
    public void PutVpn(VpnClient value)
    {
        if (remote is not null) { remote.Call(nameof(VpnClient), value); return; }
        if (!LegacyClusterSettings)
        {
            var old = VpnClients().FirstOrDefault(client => client.Id == value.Id);
            RouteSetting(CoordinatorClusterSettings.VpnClient, value.Id, old, value with
            {
                ProtectedIdentity = value.ProtectedIdentity ?? old?.ProtectedIdentity,
                DeviceAuthority = old?.DeviceAuthority ?? value.DeviceAuthority
            });
            return;
        }
        Write(c =>
        {
            RequireLegacyClusterSettings();
            using var q=c.CreateCommand();
            q.CommandText=VpnClientSql;
            q.Parameters.AddWithValue("$id",value.Id);q.Parameters.AddWithValue("$json",JsonSerializer.Serialize(value,App.Json));q.Parameters.AddWithValue("$version",value.Version);q.ExecuteNonQuery();
        });
    }
    public List<Rule> Rules() => remote is null ? ClusterRows<Rule>("rules", CoordinatorClusterSettings.Forward) : remote.Call<List<Rule>>(nameof(Rules));
    public List<Invite> Invites() => remote is null ? All<Invite>("invites") : remote.Call<List<Invite>>(nameof(Invites));
    public List<JoinRequest> JoinRequests() => remote is null ? All<JoinRequest>("join_requests") : remote.Call<List<JoinRequest>>(nameof(JoinRequests));
    public void PutJoin(JoinRequest request)
    {
        if (remote is not null) { remote.Call(nameof(PutJoin), request); return; }
        Write(c =>
        {
            using var q=c.CreateCommand();q.CommandText="INSERT INTO join_requests VALUES($id,$json) ON CONFLICT(id) DO UPDATE SET json=excluded.json";
            q.Parameters.AddWithValue("$id",request.Id);q.Parameters.AddWithValue("$json",JsonSerializer.Serialize(request,App.Json));q.ExecuteNonQuery();
        });
    }
    public Node? Self()
    {
        if (remote is not null) return remote.Call<Node?>(nameof(Self));
        if (Get("self") is not string id || Find<Node>("nodes", id) is not { } node) return null;
        var member = CoordinatorState.LoadConfiguration(this)?.Members.FirstOrDefault(member => member.Node == id);
        return ProjectRelay(node, member);
    }
    public Node? Resolve(string id)
    {
        if (remote is not null) return remote.Call<Node?>(nameof(Resolve), id);
        var roster = CoordinatorState.LoadConfiguration(this)?.Members;
        bool Allowed(Node node) => (roster is null || roster.Any(member => member.Node == node.Id && member.Fingerprint == node.Cert)) &&
            !CoordinatorRevocations.Contains(this, node);
        var exact = Find<Node>("nodes", id);
        if (exact is { Removed: false })
            return Allowed(exact) ? ProjectRelay(exact, roster?.FirstOrDefault(member => member.Node == exact.Id)) : null;
        return Nodes().FirstOrDefault(x => !x.Removed && (x.Name.Equals(id, StringComparison.OrdinalIgnoreCase) || x.Ip == id) &&
            Allowed(x));
    }
    public void Invite(Invite value)
    {
        if (remote is not null) { remote.Call(nameof(Invite), value); return; }
        Write(c =>
        {
            using var q = c.CreateCommand();
            q.CommandText = "INSERT INTO invites VALUES($id,$json) ON CONFLICT(id) DO UPDATE SET json=excluded.json";
            q.Parameters.AddWithValue("$id", value.Id); q.Parameters.AddWithValue("$json", JsonSerializer.Serialize(value, App.Json)); q.ExecuteNonQuery();
        });
    }
    public bool Consume(Invite value)
    {
        if (remote is not null) return remote.Call<bool>(nameof(Consume), value);
        return Write(c =>
        {
            using var q = c.CreateCommand();
            q.CommandText = "UPDATE invites SET json=$new WHERE id=$id AND json=$old";
            q.Parameters.AddWithValue("$id", value.Id);
            q.Parameters.AddWithValue("$old", JsonSerializer.Serialize(value, App.Json));
            q.Parameters.AddWithValue("$new", JsonSerializer.Serialize(value with { Used = true }, App.Json));
            return q.ExecuteNonQuery() == 1;
        });
    }
    public void Revoke(string id)
    {
        if (remote is not null) { remote.Call(nameof(Revoke), id); return; }
        Write(c =>
        {
            using var q = c.CreateCommand(); q.CommandText = "DELETE FROM invites WHERE id=$id";
            q.Parameters.AddWithValue("$id", id); if (q.ExecuteNonQuery() == 0) throw new Exception("Приглашение не найдено.");
        });
    }
    public void SetPing(string id, double ms, bool direct = false, string[]? route = null)
    {
        if (remote is not null) { remote.Call(nameof(SetPing), id, ms, direct, route); return; }
        Write(c =>
        {
            using var q = c.CreateCommand();
            q.CommandText = "INSERT INTO pings VALUES($id,$ms,$time) ON CONFLICT(id) DO UPDATE SET ms=excluded.ms,updated=excluded.updated";
            q.Parameters.AddWithValue("$id", id); q.Parameters.AddWithValue("$ms", ms); q.Parameters.AddWithValue("$time", App.Now); q.ExecuteNonQuery();
        });
        if (Get("self") is string self) PutPing(new PingReport(self, id, ms, App.Now, direct, route));
    }
    public void PutPing(PingReport report)
    {
        if (remote is not null) { remote.Call(nameof(PutPing), report); return; }
        if (report.Direct) PutLink(report);
        if (report.Source.Length != 16 || report.Target.Length != 16 || !double.IsFinite(report.Ms) || report.Ms < 0 || report.Updated > App.Now + 60_000 || report.Updated < App.Now - 60_000) return;
        if (report.Route is { Length: > 0 } route &&
            (route.Length > 10 || route[0] != report.Source || route[^1] != report.Target ||
             route.Any(x => x is null || x.Length != 16 || !x.All(Uri.IsHexDigit)))) return;
        if (Find<Node>("nodes", report.Source) is not { Removed: false } || Find<Node>("nodes", report.Target) is not { Removed: false }) return;
        Write(c =>
        {
            using var q = c.CreateCommand();
            q.CommandText = "INSERT INTO peer_pings(source,target,ms,updated,direct,route) VALUES($source,$target,$ms,$updated,$direct,$route) ON CONFLICT(source,target) DO UPDATE SET ms=excluded.ms,updated=excluded.updated,direct=excluded.direct,route=excluded.route WHERE excluded.updated>peer_pings.updated";
            q.Parameters.AddWithValue("$source", report.Source); q.Parameters.AddWithValue("$target", report.Target);
            q.Parameters.AddWithValue("$ms", report.Ms); q.Parameters.AddWithValue("$updated", report.Updated);
            q.Parameters.AddWithValue("$direct", report.Direct ? 1 : 0);
            q.Parameters.AddWithValue("$route", JsonSerializer.Serialize(report.Route ?? [], App.Json));
            q.ExecuteNonQuery();
        });
    }
    public List<PingReport> Pings()
    {
        if (remote is not null) return remote.Call<List<PingReport>>(nameof(Pings));
        using var c = OpenRead(); using var q = c.CreateCommand();
        q.CommandText = "SELECT source,target,ms,updated,direct,route FROM peer_pings WHERE updated>$minimum";
        q.Parameters.AddWithValue("$minimum", App.Now - 30_000);
        using var reader = q.ExecuteReader(); var result = new List<PingReport>();
        while (reader.Read()) result.Add(new PingReport(reader.GetString(0), reader.GetString(1), reader.GetDouble(2), reader.GetInt64(3), reader.GetInt64(4) != 0,
            JsonSerializer.Deserialize<string[]>(reader.GetString(5), App.Json)));
        return result;
    }
    public double? PingFrom(string source, string target)
    {
        if (remote is not null) return remote.Call<double?>(nameof(PingFrom), source, target);
        if (source == target) return 0;
        using var c = OpenRead(); using var q = c.CreateCommand();
        q.CommandText = "SELECT ms FROM peer_pings WHERE source=$source AND target=$target AND updated>$minimum";
        q.Parameters.AddWithValue("$source", source); q.Parameters.AddWithValue("$target", target);
        q.Parameters.AddWithValue("$minimum", App.Now - 30_000);
        return q.ExecuteScalar() is double ms ? ms : null;
    }
    public double? Ping(string id)
    {
        if (remote is not null) return remote.Call<double?>(nameof(Ping), id);
        if (id == Get("self")) return 0;
        using var c = OpenRead(); using var q = c.CreateCommand();
        q.CommandText = "SELECT ms FROM pings WHERE id=$id AND updated>$time";
        q.Parameters.AddWithValue("$id", id); q.Parameters.AddWithValue("$time", App.Now - 30000);
        return q.ExecuteScalar() is double d ? d : null;
    }
}
