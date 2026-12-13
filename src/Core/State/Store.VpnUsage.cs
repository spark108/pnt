using System.Text.Json;
using Microsoft.Data.Sqlite;
using Pnt.Vpn;

namespace Pnt.Core;

sealed partial class Store
{
    internal void RecordVpnUsage(string node,IReadOnlyDictionary<string,VpnStatistics> samples,long now) => Write(connection =>
    {
        using var tx=connection.BeginTransaction(deferred:false);
        SqliteCommand Command(string sql,params (string,object?)[] values)
        {
            var command=connection.CreateCommand();command.Transaction=tx;command.CommandText=sql;
            foreach(var (key,value) in values)command.Parameters.AddWithValue(key,value??DBNull.Value);
            return command;
        }
        void Execute(string sql,params (string,object?)[] values){using var command=Command(sql,values);command.ExecuteNonQuery();}
        using(var latest=Command("SELECT v FROM meta WHERE k='vpn_usage_updated'"))
            if(long.TryParse(latest.ExecuteScalar() as string,out var recorded)&&now<=recorded){tx.Commit();return;}
        Execute("INSERT INTO meta(k,v) VALUES('vpn_usage_since',$now) ON CONFLICT(k) DO NOTHING",("$now",now.ToString()));
        var previous=new Dictionary<string,(long Time,long Rx,long Tx,string? Session)>();
        using(var command=Command("SELECT client,observed,received,sent,session FROM vpn_usage_state"))
        using(var reader=command.ExecuteReader())
            while(reader.Read())previous[reader.GetString(0)]=(reader.GetInt64(1),reader.GetInt64(2),reader.GetInt64(3),reader.IsDBNull(4)?null:reader.GetString(4));
        foreach(var client in samples.Keys.Union(previous.Keys))
        {
            if(client.Length!=16||!client.All(Uri.IsHexDigit))continue;
            var known=previous.TryGetValue(client,out var old);if(known&&now<=old.Time)continue;
            samples.TryGetValue(client,out var stats);
            var connected=stats is {Exists:true,Connected:true};
            var rx=Math.Max(0,stats?.Received??old.Rx);var sent=Math.Max(0,stats?.Sent??old.Tx);
            var deltaRx=known&&stats?.Exists==true?(rx>=old.Rx?rx-old.Rx:rx):0;
            var deltaTx=known&&stats?.Exists==true?(sent>=old.Tx?sent-old.Tx:sent):0;
            var session=old.Session;
            if(session is not null&&(!connected||now-old.Time>VpnUsage.SessionGap))
            {
                Execute("UPDATE vpn_usage_sessions SET ended=last_seen WHERE id=$id AND ended=0",("$id",session));session=null;
            }
            if(connected)
            {
                var mode=stats!.Mode=="relay"?"relay":"direct";
                var path=mode=="relay"?stats.Route??[node]:[node];
                if(path.Length is <1 or >10||path[^1]!=node||path.Distinct().Count()!=path.Length||path.Any(n=>n.Length!=16||!n.All(Uri.IsHexDigit)))throw new IOException("Недопустимый маршрут статистики VPN.");
                if(session is null)
                {
                    session=Guid.NewGuid().ToString("N");
                    Execute("INSERT INTO vpn_usage_sessions(id,client,started,last_seen) VALUES($id,$client,$now,$now)",("$id",session),("$client",client),("$now",now));
                }
                Execute("UPDATE vpn_usage_sessions SET last_seen=$now,received=received+$rx,sent=sent+$tx WHERE id=$id",("$id",session),("$now",now),("$rx",deltaRx),("$tx",deltaTx));
                Execute("INSERT INTO vpn_usage_paths VALUES($id,$mode,$route,$now,$now,$rx,$tx) ON CONFLICT(session,mode,route) DO UPDATE SET last_seen=excluded.last_seen,received=received+excluded.received,sent=sent+excluded.sent",
                    ("$id",session),("$mode",mode),("$route",JsonSerializer.Serialize(path,App.Json)),("$now",now),("$rx",deltaRx),("$tx",deltaTx));
            }
            Execute("INSERT INTO vpn_usage_state VALUES($client,$now,$rx,$tx,$session) ON CONFLICT(client) DO UPDATE SET observed=excluded.observed,received=excluded.received,sent=excluded.sent,session=excluded.session",
                ("$client",client),("$now",now),("$rx",rx),("$tx",sent),("$session",session));
        }
        Execute("INSERT INTO meta(k,v) VALUES('vpn_usage_updated',$now) ON CONFLICT(k) DO UPDATE SET v=excluded.v",("$now",now.ToString()));
        tx.Commit();
    });

    internal VpnUsageReport ReadVpnUsage(long now)
    {
        using var connection=OpenRead();using var tx=connection.BeginTransaction(deferred:true);
        SqliteCommand Command(string sql)
        {var command=connection.CreateCommand();command.Transaction=tx;command.CommandText=sql;command.Parameters.AddWithValue("$minimum",now-VpnUsage.SessionGap);return command;}
        var clients=new List<VpnUsageClient>();var routes=new List<VpnUsageRoute>();var nodes=new List<VpnUsageNode>();long since=0,updated=0;
        using(var command=Command("SELECT v FROM meta WHERE k='vpn_usage_since'"))long.TryParse(command.ExecuteScalar() as string,out since);
        using(var command=Command("SELECT v FROM meta WHERE k='vpn_usage_updated'"))long.TryParse(command.ExecuteScalar() as string,out updated);
        using(var command=Command("SELECT client,count(*),sum(ended=0 AND last_seen>=$minimum),sum(EXISTS(SELECT 1 FROM vpn_usage_paths p WHERE p.session=s.id AND mode='direct')),sum(EXISTS(SELECT 1 FROM vpn_usage_paths p WHERE p.session=s.id AND mode='relay')),sum(received),sum(sent),max(last_seen) FROM vpn_usage_sessions s GROUP BY client ORDER BY count(*) DESC,client"))
        using(var reader=command.ExecuteReader())while(reader.Read())clients.Add(new(reader.GetString(0),reader.GetInt64(1),reader.GetInt64(2),reader.GetInt64(3),reader.GetInt64(4),reader.GetInt64(5),reader.GetInt64(6),reader.GetInt64(7)));
        using(var command=Command("SELECT mode,route,count(*),sum(received),sum(sent) FROM vpn_usage_paths GROUP BY mode,route ORDER BY count(*) DESC,mode,route"))
        using(var reader=command.ExecuteReader())while(reader.Read())routes.Add(new(reader.GetString(0),JsonSerializer.Deserialize<string[]>(reader.GetString(1),App.Json)!,reader.GetInt64(2),reader.GetInt64(3),reader.GetInt64(4)));
        using(var command=Command("SELECT j.value,count(DISTINCT p.session),count(DISTINCT s.client),count(DISTINCT CASE WHEN j.key=0 THEN p.session END),count(DISTINCT CASE WHEN j.key>0 THEN p.session END),sum(p.received),sum(p.sent) FROM vpn_usage_paths p JOIN vpn_usage_sessions s ON s.id=p.session JOIN json_each(p.route) j WHERE p.mode='relay' AND (j.key=0 OR j.key<json_array_length(p.route)-1) GROUP BY j.value ORDER BY count(DISTINCT p.session) DESC,j.value"))
        using(var reader=command.ExecuteReader())while(reader.Read())nodes.Add(new(reader.GetString(0),reader.GetInt64(1),reader.GetInt64(2),reader.GetInt64(3),reader.GetInt64(4),reader.GetInt64(5),reader.GetInt64(6)));
        tx.Commit();return new(since,updated,clients.ToArray(),routes.ToArray(),nodes.ToArray());
    }
}
