using System.Text.Json;
using System.Security.Cryptography.X509Certificates;
using Pnt.Cli;
using Pnt.Core;
using Pnt.Transport;

namespace Pnt.Vpn;

record VpnUsageClient(string Client,long Connections,long Active,long Direct,long Relay,long Received,long Sent,long LastSeen);

record VpnUsageRoute(string Mode,string[] Route,long Connections,long Received,long Sent);

record VpnUsageNode(string Node,long Connections,long Clients,long Entry,long Transit,long Received,long Sent);

record VpnUsageReport(long Since,long Updated,VpnUsageClient[] Clients,VpnUsageRoute[] Routes,VpnUsageNode[] Nodes);

static class VpnUsage
{
    internal const long SessionGap=180_000;
    static readonly SemaphoreSlim sampling=new(1,1);
    static long nextSample;

    internal static async Task<Dictionary<string,VpnStatistics>> ReadClients(Store db,X509Certificate2 cert,CancellationToken token)
    {
        await sampling.WaitAsync(token);
        try
        {
            var raw=JsonSerializer.Deserialize<Dictionary<string,VpnStatistics>>(await VpnAdapter.Run("clients",null,[],token),App.Json)??[];
            var now=App.Now;
            var clients=raw.ToDictionary(p=>p.Key,p=>VpnConnections.Observe(Certificate.Id(cert),p.Key,p.Value,now/1000));
            Record(db,Certificate.Id(cert),clients,now);
            return clients;
        }
        finally{sampling.Release();}
    }
    internal static async Task Sample(Store db,X509Certificate2 cert,CancellationToken token)
    {
        if(!OperatingSystem.IsLinux()||Environment.TickCount64<Volatile.Read(ref nextSample)||db.Get("left")=="1"||db.Self()?.Removed!=false||!db.VpnServers().Any(s=>s.Id==db.Get("self")))return;
        Volatile.Write(ref nextSample,Environment.TickCount64+15_000);
        using var timeout=CancellationTokenSource.CreateLinkedTokenSource(token);timeout.CancelAfter(TimeSpan.FromSeconds(30));
        try{await ReadClients(db,cert,timeout.Token);}
        catch(OperationCanceledException)when(token.IsCancellationRequested){}
        catch(Exception e){Console.Error.WriteLine("pnt: VPN usage: "+e.Message);}
    }

    internal static void Record(Store db,string node,IReadOnlyDictionary<string,VpnStatistics> samples,long now) =>
        db.RecordVpnUsage(node,samples,now);

    internal static VpnUsageReport Read(Store db,long now) => db.ReadVpnUsage(now);

    internal static void Print(Store db,VpnUsageReport report,long now)
    {
        var nodeNames=db.Nodes().ToDictionary(n=>n.Id,n=>n.Name);
        var clientNames=db.VpnClients().ToDictionary(c=>c.Id,c=>c.Name);
        string Date(long value)=>value==0?"—":DateTimeOffset.FromUnixTimeMilliseconds(value).ToString("u");
        string Bytes(long value)=>$"{value:N0} Б";
        string NodeName(string id)=>nodeNames.GetValueOrDefault(id,id);
        string ClientName(string id)=>clientNames.GetValueOrDefault(id,id);
        Console.WriteLine("Накопительная статистика подключений (наблюдения AmneziaWG)");
        CliOutput.Table(["С начала (UTC)","Последний замер (UTC)","Подключений","Клиентов","Активно","Принято сервером","Отправлено сервером"],[[Date(report.Since),Date(report.Updated),report.Clients.Sum(c=>c.Connections).ToString(),report.Clients.Length.ToString(),report.Clients.Sum(c=>c.Active).ToString(),Bytes(report.Clients.Sum(c=>c.Received)),Bytes(report.Clients.Sum(c=>c.Sent))]]);
        if(report.Since==0){Console.WriteLine("Наблюдения ещё не собраны службой выходного VPN-узла.");return;}
        if(report.Updated==0||now-report.Updated>60_000)Console.WriteLine("Замеры устарели или недоступны; исторические данные сохранены.");
        if(report.Clients.Length==0){Console.WriteLine("VPN-подключения пока не наблюдались.");return;}
        CliOutput.Table(["Способ","Подключений"],[[CliOutput.Mode("прямое"),report.Clients.Sum(c=>c.Direct).ToString()],[CliOutput.Mode("транспорт"),report.Clients.Sum(c=>c.Relay).ToString()]]);
        CliOutput.Table(["ID клиента","Имя","Подключений","Активно","Прямое","Транспорт","Принято","Отправлено","Последний раз (UTC)"],report.Clients.Select(c=>new CliCell[]{c.Client,ClientName(c.Client),c.Connections.ToString(),c.Active.ToString(),c.Direct.ToString(),c.Relay.ToString(),Bytes(c.Received),Bytes(c.Sent),Date(c.LastSeen)}));
        CliOutput.Table(["Способ","Подключений","Принято","Отправлено","Маршрут (имя / ID)"],report.Routes.Select(r=>new CliCell[]{CliOutput.Mode(r.Mode=="relay"?"транспорт":"прямое"),r.Connections.ToString(),Bytes(r.Received),Bytes(r.Sent),string.Join(" → ",r.Route.Select(id=>NodeName(id)+" / "+id))}));
        if(report.Nodes.Length>0)CliOutput.Table(["ID узла","Узел","Подключений","Клиентов","Вход","Транзит","Принято","Отправлено"],report.Nodes.Select(n=>new CliCell[]{n.Node,NodeName(n.Node),n.Connections.ToString(),n.Clients.ToString(),n.Entry.ToString(),n.Transit.ToString(),Bytes(n.Received),Bytes(n.Sent)}));
        Console.WriteLine("Опрос каждые 15 с; перерыв более 180 с означает новое подключение. Способы и маршруты одного сеанса могут пересекаться. Трафик — с начала наблюдений; распределение по маршрутам приблизительное.");
    }
}
