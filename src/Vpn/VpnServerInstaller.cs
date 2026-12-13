using System.Diagnostics;
using System.Text.Json;
using Pnt.Platform;

namespace Pnt.Vpn;

record VpnServerConfiguration(string Id,string Kind,string Interface,string Config,bool Active,bool Supported,string Reason,string Address,int Port,string? Container,bool Selected=false);

static class VpnServerInstaller
{
    static string Source()
    {
        var assembly=typeof(VpnServerInstaller).Assembly;
        using var stream=assembly.GetManifestResourceStream(assembly.GetManifestResourceNames().Single(n=>n.EndsWith(".deploy.vpn_server.py")))!;
        using var reader=new StreamReader(stream);return reader.ReadToEnd();
    }
    static Process Process(string source,bool capture)
    {
        if(!OperatingSystem.IsLinux())throw new PlatformNotSupportedException("Установка сервера AmneziaWG поддерживается только на Debian Linux.");
        var process=new Process{StartInfo=new ProcessStartInfo("python3"){UseShellExecute=false,RedirectStandardInput=true,RedirectStandardOutput=capture,RedirectStandardError=capture}};
        process.StartInfo.ArgumentList.Add("-u");process.StartInfo.ArgumentList.Add("-c");process.StartInfo.ArgumentList.Add(source);
        process.StartInfo.Environment["PNT_VPN_DATA"]=Path.Combine(App.Dir,"vpn");
        return process;
    }
    public static Task<string> Inventory(CancellationToken token)=>Request("inventory",token);
    public static Task<string> Control(string action,CancellationToken token)
    {
        if(action is not ("start" or "stop" or "restart"))throw new ArgumentException("Неверная операция AmneziaWG.");
        return Request(action,token);
    }
    static async Task<string> Request(string action,CancellationToken token)
    {
        using var process=Process(Source(),true);process.Start();
        var output=process.StandardOutput.ReadToEndAsync(token);var error=process.StandardError.ReadToEndAsync(token);
        await process.StandardInput.WriteLineAsync(JsonSerializer.Serialize(new{action},App.Json));process.StandardInput.Close();
        try{await process.WaitForExitAsync(token);}catch{process.Kill(true);throw;}
        if(process.ExitCode!=0)throw new IOException((await error).Trim());
        return (await output).Trim();
    }
    internal static bool ValidSelection(string selection) => selection == "new" ||
        selection.Length == 24 && selection.All(char.IsAsciiHexDigitLower);

    public static async Task<int> Setup(string selection, CancellationToken token = default)
    {
        LocalAccess.DemandAdministrator();
        if (!ValidSelection(selection)) throw new ArgumentException("Неверный ID конфигурации AmneziaWG.");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromMinutes(30));
        timeout.Token.ThrowIfCancellationRequested();
        var source=Source();using var process=Process(source,false);process.Start();
        try
        {
            await process.StandardInput.WriteLineAsync(JsonSerializer.Serialize(new { action = "install", selection, source }, App.Json).AsMemory(), timeout.Token);
            process.StandardInput.Close();
            await process.WaitForExitAsync(timeout.Token);
        }
        catch (Exception error)
        {
            if (!process.HasExited) process.Kill(true);
            if (error is OperationCanceledException && !token.IsCancellationRequested)
                throw new IOException("Истекло время установки AmneziaWG.", error);
            throw;
        }
        return process.ExitCode;
    }
    public static string Choose(VpnServerConfiguration[] configurations,TextReader input,TextWriter output)
    {
        if(configurations.Length==0){output.WriteLine("Конфигураций AmneziaWG нет. Будет создана новая серверная конфигурация.");return "new";}
        output.WriteLine("Найденные конфигурации AmneziaWG:");
        for(var i=0;i<configurations.Length;i++)
        {
            var item=configurations[i];output.WriteLine($"{i+1}. {item.Interface}  {item.Kind}  {item.Container??item.Config}  {item.Address}  UDP {item.Port}  "+(item.Active?"запущен":"остановлен")+(item.Selected?"  [PNT]":"")+(item.Supported?"":"  [недоступен: "+item.Reason+"]"));
        }
        output.WriteLine("0. Создать новую конфигурацию и прикрепить её");
        var current=Array.FindIndex(configurations,c=>c.Selected&&c.Supported);
        while(true)
        {
            output.Write("Выберите номер"+(current>=0?$" [{current+1}]":"")+" или q для отмены: ");output.Flush();
            var answer=input.ReadLine()?.Trim()??throw new IOException("Выбор не получен. Установка не начата.");
            if(answer.Equals("q",StringComparison.OrdinalIgnoreCase))throw new OperationCanceledException("Установка отменена.");
            if(answer.Length==0&&current>=0)return configurations[current].Id;
            if(int.TryParse(answer,out var selected))
            {
                if(selected==0)return "new";
                if(selected>0&&selected<=configurations.Length&&configurations[selected-1].Supported)return configurations[selected-1].Id;
            }
            output.WriteLine("Укажите номер доступной серверной конфигурации или 0.");
        }
    }
}
