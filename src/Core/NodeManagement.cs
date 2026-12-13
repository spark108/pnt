using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Pnt.Cli;
using Pnt.Cluster;
using Pnt.Platform;
using Pnt.Storage;
using Pnt.Transport;

namespace Pnt.Core;

static class NodeManagement
{
    internal const string RebootOperation = "node-reboot";
    internal const string LeaveOperation = "node-leave";
    internal const string PruneOperation = "node-prune";
    internal const string NameOperation = "node-name";
    internal const string MaintenanceOperation = "node-maintenance";
    internal const string TapRestartOperation = "tap-restart";

    static bool Active(Store db)=>db.Get("cluster") is not null&&db.Get("left")!="1"&&db.Self() is {Removed:false};
    internal static Node SetRelay(Store db,string? selector,bool enabled)
    {
        if(!Active(db))throw new IOException("Узел не состоит в активном кластере.");
        if (CoordinatorState.Load(db) is not null)
            throw new UnauthorizedAccessException("Режим реле подписывает действующий координатор PNT.");
        var node=db.Resolve(selector??db.Get("self")!)??throw new ArgumentException("Узел не найден.");
        if(node.RelayEnabled==enabled)return node;
        var updated=node with{RelayEnabled=enabled,Version=Math.Max(App.Now,node.Version+1)};db.Put(updated);return updated;
    }
    internal static async Task Relay(Store db,X509Certificate2 cert,string action,string[] args)
    {
        if(!Active(db))throw new IOException("Узел не состоит в активном кластере.");
        if(args.Length>1||action is not ("enable" or "disable" or "status"))throw new ArgumentException("pnt node relay on|off|status [node]");
        var selector=args.FirstOrDefault();
        var node = db.Resolve(selector ?? db.Get("self")!) ?? throw new ArgumentException("Узел не найден.");
        var coordinated = false;
        if (action != "status")
        {
            var enabled = action == "enable";
            var mode = CoordinatorState.Load(db)?.Configuration.Mode;
            if (mode == CoordinatorState.Audit) throw new IOException("Изменение реле приостановлено на время холодного перехода PNT.");
            if (mode == CoordinatorState.Ready)
            {
                coordinated = true;
                LocalAccess.DemandAdministrator();
                await CoordinatorMigration.Request(cert, new Message(CoordinatorTopology.LocalRelayRequest,
                    Secret: StorageControl.ReadLocalAuthority(App.Dir),
                    StoreData: JsonSerializer.SerializeToElement(new CoordinatorRelayEdit(node.Id, enabled), App.Json)), TimeSpan.FromSeconds(120));
                node = db.Resolve(node.Id) ?? throw new IOException("Узел вышел из действующего состава PNT.");
            }
            else if (node.Id == db.Get("self")) node = SetRelay(db, selector, enabled);
            else throw new IOException("Изменение режима реле другого узла требует действующего координатора PNT.");
        }
        CliOutput.Table(["ID","Узел","Транзит"],[[node.Id,node.Name,new(node.RelayEnabled?"включён":"только резерв",node.RelayEnabled?"green":"yellow")]]);
        if (action == "status" && node.Id == db.Get("self") &&
            CoordinatorTopology.LocalRelayPreference(db) is { } preference && preference.Enabled != node.RelayEnabled &&
            CoordinatorState.Load(db)?.Configuration.Revision == preference.Revision)
            Console.WriteLine($"Сохранённая локальная настройка реле: {(preference.Enabled ? "on" : "off")}. Действующий режим транзита указан в таблице.");
        if (action != "status")
        {
            if (coordinated)
                Console.WriteLine(CoordinatorPartitionEdits.Active(db) is null ? "Настройка подтверждена координатором PNT."
                    : "Временная настройка подтверждена координатором связной части PNT.");
            else
                Console.WriteLine("Настройка отправлена кластеру: " + await App.Broadcast(db, cert) + ".");
        }
    }
    internal static bool ConfirmReboot(Node target,bool force,TextReader input,TextWriter output)
    {
        output.WriteLine((force?"Принудительная перезагрузка ОС":"Полная перезагрузка ОС")+": "+CliOutput.Clean(target.Name)+" ("+target.Id+").");
        output.Write("Введите ID узла для подтверждения: ");output.Flush();
        return string.Equals(input.ReadLine()?.Trim(),target.Id,StringComparison.OrdinalIgnoreCase);
    }

    internal static async Task Placement(Store db, X509Certificate2 cert, string scope, string[] args)
    {
        if (!Active(db)) throw new IOException("Узел не состоит в активном кластере.");
        Node Resolve(string? key) => db.Resolve(key ?? db.Get("self")!) ?? throw new ArgumentException("Узел не найден.");

        if (args is ["show" or "list", .. var target])
        {
            var node = Resolve(target.FirstOrDefault());
            var members = db.Nodes().Where(member => !member.Removed).ToDictionary(member => member.Id);
            var parents = NodePlacement.Parents(members.Values, db.NodePlacements());
            if (scope == "parent")
            {
                if (parents.TryGetValue(node.Id, out var parent))
                    CliOutput.Table(["ID", "Родительский узел"], [[parent, members[parent].Name]]);
                else Console.WriteLine("Родительский узел не задан.");
            }
            else
            {
                var children = parents.Where(edge => edge.Value == node.Id).Select(edge => members[edge.Key])
                    .OrderBy(child => child.Name, StringComparer.OrdinalIgnoreCase).ToArray();
                if (children.Length == 0) Console.WriteLine("Дочерние узлы не заданы.");
                else CliOutput.Table(["ID", "Дочерний узел"], children.Select(child => new CliCell[] { child.Id, child.Name }));
            }
            return;
        }

        LocalAccess.DemandAdministrator();
        var edit = (scope, args) switch
        {
            ("parent", ["set", var parent, .. var child]) => new CoordinatorParentEdit(Resolve(child.FirstOrDefault()).Id, Resolve(parent).Id, null),
            ("parent", ["clear", .. var child]) => new CoordinatorParentEdit(Resolve(child.FirstOrDefault()).Id, null, null),
            ("children", ["add", var child, .. var parent]) => new CoordinatorParentEdit(Resolve(child).Id, Resolve(parent.FirstOrDefault()).Id, null),
            ("children", ["remove", var child, .. var parent]) => new CoordinatorParentEdit(Resolve(child).Id, null, Resolve(parent.FirstOrDefault()).Id),
            _ => throw new ArgumentException("Укажите pnt node parent или pnt node children.")
        };
        var mode = CoordinatorState.Load(db)?.Configuration.Mode;
        if (mode == CoordinatorState.Audit) throw new IOException("Изменение связей размещения приостановлено на время холодного перехода PNT.");
        bool changed;
        if (mode == CoordinatorState.Ready)
        {
            var request = new Message(CoordinatorTopology.LocalPlacementRequest, Secret: StorageControl.ReadLocalAuthority(App.Dir),
                StoreData: JsonSerializer.SerializeToElement(edit, App.Json));
            var reply = await CoordinatorMigration.Request(cert, request, TimeSpan.FromSeconds(35));
            changed = reply.StoreData?.Deserialize<bool>(App.Json) ?? throw new IOException("Координатор не подтвердил связь размещения.");
        }
        else changed = db.ChangeNodePlacement(edit.Child, edit.Parent, edit.ExpectedParent);
        if (changed) Console.WriteLine("Связь размещения сохранена. Узлов получило обновление: " + await App.Broadcast(db, cert) + ".");
        else Console.WriteLine("Связь размещения уже в требуемом состоянии.");
    }
    internal static async Task Reboot(Store db,X509Certificate2 cert,string destination,bool force,bool selectionConfirmed=false)
    {
        var target=db.Resolve(destination)??throw new Exception("Узел не найден.");
        if(target.Platform is not ("linux" or "windows"))throw new PlatformNotSupportedException("Перезагрузка поддерживается на Linux и Windows.");
        if(Console.IsInputRedirected)throw new IOException("Для подтверждения перезагрузки нужен интерактивный терминал.");
        if(!selectionConfirmed&&!ConfirmReboot(target,force,Console.In,Console.Out)){Console.WriteLine("Перезагрузка отменена.");return;}
        await CoordinatorNodeOperations.Request(cert, target.Id, RebootOperation, JsonSerializer.SerializeToElement(force, App.Json));
        Console.WriteLine("Узел подтвердил, что "+(force?"принудительная перезагрузка":"перезагрузка")+" ОС запланирована.");
    }

    internal static async Task<JsonElement?> ApplyOperation(Store db, CoordinatorNodeOperation operation,
        Func<string, bool, Task> schedule)
    {
        if (!Active(db) || db.Self() is not { } self || self.Id != operation.Target)
            throw new UnauthorizedAccessException("Операция не относится к действующему локальному узлу PNT.");
        switch (operation.Kind)
        {
            case RebootOperation when operation.Payload is { ValueKind: JsonValueKind.True or JsonValueKind.False } force &&
                operation.RequestId != Guid.Empty:
                await schedule(operation.RequestId.ToString("N"), force.GetBoolean());
                break;
            case NameOperation when operation.Payload is { ValueKind: JsonValueKind.String } name:
                var value = name.GetString();
                if (string.IsNullOrWhiteSpace(value) || value.Length > 64 || value.Any(char.IsControl))
                    throw new ArgumentException("Имя должно содержать от 1 до 64 видимых символов.");
                db.ChangeOwnNode(current => current with { Name = value });
                break;
            case MaintenanceOperation when operation.Payload is { ValueKind: JsonValueKind.True or JsonValueKind.False } mode:
                var updating = mode.GetBoolean();
                db.ChangeOwnNode(current => current with { Updating = updating, UpdatingSince = updating ? App.Now : 0 });
                break;
            case LeaveOperation when operation.Payload is null && operation.RequestId != Guid.Empty:
                CoordinatorState.PrepareDeparture(db);
                break;
            default:
                throw new ArgumentException("Неподдерживаемая операция или неверные параметры управления узлом PNT.");
        }
        return null;
    }
    internal static Node Leave(Store db)
    {
        var self=db.Self()??throw new Exception("Узел не состоит в кластере.");
        var departed=self with{Removed=true,Version=Math.Max(App.Now,self.Version+1)};
        db.Put(departed);db.Set("left","1");return departed;
    }

    internal static async Task LeaveCommand(Store db, X509Certificate2 cert)
    {
        if (CoordinatorState.Load(db) is null)
        {
            Leave(db);
            Console.WriteLine("Локальный выход зарегистрирован.");
            return;
        }
        await CoordinatorNodeOperations.Request(cert, Certificate.Id(cert), LeaveOperation);
        Console.WriteLine("Запрос на добровольный выход обработан локально.");
    }

    internal static async Task Kick(Store db,X509Certificate2 cert,string destination)
    {
        var target=db.Resolve(destination)??throw new Exception("Узел не найден.");
        if(target.Id==db.Get("self"))throw new Exception("Для текущего узла используйте pnt node leave.");
        await CoordinatorNodeOperations.Request(cert, target.Id, LeaveOperation);
        Console.WriteLine("Координатор подтвердил добровольный выход узла.");
    }

    internal static async Task Prune(Store db, X509Certificate2 cert, string selector)
    {
        var coordinator = CoordinatorState.Load(db)?.Configuration.Coordinator ??
            throw new IOException("Исключение требует действующего координатора PNT.");
        var target = db.Nodes().FirstOrDefault(member => member.Id.Equals(selector, StringComparison.OrdinalIgnoreCase)) ??
            db.Resolve(selector) ?? throw new ArgumentException("Для отозванного участника укажите его ID.");
        if (target.Id == Certificate.Id(cert)) throw new ArgumentException("Используйте pnt node leave.");
        await CoordinatorNodeOperations.Request(cert, coordinator, PruneOperation, JsonSerializer.SerializeToElement(target.Id, App.Json));
        Console.WriteLine("Координатор исключил отозванный узел из подписанного состава.");
    }
}
