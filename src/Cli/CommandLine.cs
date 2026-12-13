using System.CommandLine;

namespace Pnt.Cli;

static class CommandLine
{
    public static Task<int> Run(string[] args, Func<string[], Task<int>> execute, bool clustered = false)
    {
        if (args is ["sh", var target, .. var tail] && target is not ("--help" or "-h" or "-?" or "help") && tail.Length > 0)
        {
            if (tail is ["--interactive" or "-i"]) throw new ArgumentException("После --interactive или -i укажите команду.");
            if (tail[0] == "-i") return execute(["sh", target, "--interactive", .. tail[1..]]);
            return execute(args);
        }
        var root = Build(execute, clustered);
        if (args is ["help", .. var path]) args = [.. path, "--help"];
        if (args.Length == 0) args = ["--help"];
        var current = (Command)root;
        var groupsOnly = true;
        var targetSeen=false;
        foreach (var token in args)
        {
            var child = current.Subcommands.FirstOrDefault(c => c.Name == token);
            if(child is null&&current.Name=="node"&&!targetSeen&&(token=="*"||token.Length==16&&token.All(Uri.IsHexDigit))){targetSeen=true;continue;}
            if (child is null && current.Name == "server" && !targetSeen && !token.StartsWith('-')) { targetSeen = true; continue; }
            if (child is null && current.Name == "group" && !targetSeen && !token.StartsWith('-')) { targetSeen = true; continue; }
            if (child is null) { groupsOnly = false; break; }
            current = child;
        }
        if (groupsOnly && current.Subcommands.Count > 0 && args is not ["update"]) args = [.. args, "--help"];
        return root.Parse(args).InvokeAsync(new InvocationConfiguration { EnableDefaultExceptionHandler = false });
    }

    internal static RootCommand Build(Func<string[], Task<int>> execute, bool clustered = false)
    {
        var nodeTarget=new Argument<string>("id"){Arity=ArgumentArity.ZeroOrOne,Description="ID узла или * для команды reboot; указывается перед reboot."};
        var root = new RootCommand("PNT — управление децентрализованной сетью серверов. Селекторы: * — все, запятая — список, -id — исключение. Требуется подтверждение Y/N.");
        var proxyGroupName = new Argument<string>("group_name")
            { Arity = ArgumentArity.ZeroOrOne, Description = "Имя группы проксирования." };
        var groups = new Dictionary<string, Command> { [""] = root };
        void Group(string path, string description)
        {
            var split = path.LastIndexOf(' ');
            var parent = split < 0 ? "" : path[..split];
            var command = new Command(path[(split + 1)..], description);
            groups[parent].Subcommands.Add(command);
            groups[path] = command;
        }
        void Leaf(string path, string description, (string Name, string Description)[]? parameters = null,
            (string Name, string Description, bool Required)[]? options = null, string[]? flags = null,
            string? dispatch = null, bool hidden = false, string? legacy = null)
        {
            var split = path.LastIndexOf(' ');
            var parent = split < 0 ? "" : path[..split];
            var command = new Command(path[(split + 1)..], description);
            var arguments = (parameters ?? []).Select(p => new Argument<string>(p.Name.TrimEnd('?'))
            {
                Description = p.Description + (path is not ("node list" or "vpn client get" or "update resolve") &&
                    p.Name.TrimEnd('?') is "node" or "client" or "from" ? " Селекторы: *, id1,id2, *,-id; требуется Y/N." : ""),
                Arity = p.Name.EndsWith('?') ? ArgumentArity.ZeroOrOne : ArgumentArity.ExactlyOne
            }).ToArray();
            var named = (options ?? []).Select(o => new Option<string>(o.Name)
                { Description = o.Description, Required = o.Required }).ToArray();
            var switches = (flags ?? []).Select(f => new Option<bool>(f, f switch
            {
                "--interactive" => ["-i"],
                "--tap" => ["-t"],
                "--version" when path == "node list" => ["-v"],
                "--priority" when path == "node list" => ["-p"],
                "--all" when path == "storage ls" => ["-a"],
                "--almost-all" => ["-A"],
                "--directory" => ["-d"],
                "--long" => ["-l"],
                "--human-readable" => ["-h"],
                "--one-per-line" => ["-1"],
                "--time" => ["-t"],
                "--size" => ["-S"],
                "--reverse" => ["-r"],
                _ => []
            })
            {
                Description = f switch
                {
                    "--fingerprint" => "Показать отпечаток сертификата.",
                    "--require-cluster" => "Вернуть ошибку, если узел не состоит в активном кластере.",
                    "--confirm" when path.StartsWith("storage trash ", StringComparison.Ordinal) => "Подтвердить безвозвратное удаление.",
                    "--confirm" when path == "storage remove" => "Подтвердить перенос каталога с содержимым в корзину.",
                    "--confirm" => "Подтвердить исключение пустой области.",
                    "--recursive" => "Рекурсивно удалить записи каталога.",
                    "--deleted" => "Включить историю удалённого файла.",
                    "--tap" => "Показать MAC, адреса и RTT сети TAP.",
                    "--version" when path == "node list" => "Показать версию PNT на каждом узле.",
                    "--priority" when path == "node list" => "Показать приоритет узла первым столбцом.",
                    "--all" when path == "storage ls" => "Включить скрытые имена и записи текущего и родительского каталогов.",
                    "--almost-all" => "Включить скрытые имена без записей текущего и родительского каталогов.",
                    "--directory" => "Показать сам каталог.",
                    "--long" => "Показать тип, размер и время изменения.",
                    "--human-readable" => "Показать размер с единицами в длинном выводе.",
                    "--one-per-line" => "Показать по одному имени на строку.",
                    "--time" => "Сортировать по времени, сначала новые.",
                    "--size" => "Сортировать по размеру, сначала большие.",
                    "--reverse" => "Обратить порядок сортировки.",
                    "--json" => "Показать полный вывод в JSON.",
                    "--interactive" when path == "node list" => "Обновлять таблицу на месте до Ctrl+C.",
                    _ => "Интерактивный режим."
                }
            }).ToArray();
            foreach (var argument in arguments) command.Arguments.Add(argument);
            foreach (var option in named) command.Options.Add(option);
            foreach (var flag in switches) command.Options.Add(flag);
            if (path == "storage ls") command.Validators.Add(result =>
            {
                if (result.GetValue(named[1]) is { } color && color is not ("auto" or "always" or "never"))
                    result.AddError("Для --color укажите auto, always или never.");
            });
            if(path.StartsWith("node "))command.Validators.Add(result=>
            {
                if(result.GetValue(nodeTarget) is not null)result.AddError("Эта команда используется без ID перед подкомандой.");
            });
            if (path == "install") command.Validators.Add(result =>
            {
                if (result.GetValue(named[1]) is not null && result.GetValue(named[0]) is null)
                    result.AddError("Для удалённой установки из файла укажите -r и --package.");
            });
            var scopedProxyGroup = path.StartsWith("proxy group address ", StringComparison.Ordinal) ||
                path.StartsWith("proxy group node ", StringComparison.Ordinal);
            if (scopedProxyGroup) command.Validators.Add(result =>
            {
                if (result.GetValue(proxyGroupName) is null) result.AddError("Укажите имя группы перед подкомандой.");
            });
            if (path is "proxy group create" or "proxy group remove") command.Validators.Add(result =>
            {
                if (result.GetValue(proxyGroupName) is not null) result.AddError("Укажите имя группы после команды.");
            });
            command.SetAction(async (result, cancellation) =>
            {
                var values = (dispatch ?? legacy ?? path).Split(' ').ToList();
                if (scopedProxyGroup) values.Insert(2, result.GetValue(proxyGroupName)!);
                foreach (var argument in arguments)
                {
                    var value = result.GetValue(argument) ?? (path == "storage ls" ? "." : null);
                    if (value is not null) values.Add(value);
                }
                foreach (var option in named)
                    if (result.GetValue(option) is { } value) { values.Add(option.Name); values.Add(value); }
                foreach (var flag in switches)
                    if (result.GetValue(flag)) values.Add(flag.Name);
                return await execute(values.ToArray());
            });
            command.Hidden = hidden;
            groups[parent].Subcommands.Add(command);
            if (legacy is not null) Leaf(legacy, description, parameters, options, flags, dispatch, hidden: true);
        }
        Group("node", "Узлы, подключение и управление кластером.");
        groups["node"].Arguments.Add(nodeTarget);
        var reboot=new Command("reboot","Запланировать перезагрузку ОС. Свой узел сообщает результат, чужому поручение выдаёт координатор. Требует подтверждения.");
        var forceReboot=new Option<bool>("-f"){Description="Принудительная перезагрузка; подтверждение остаётся обязательным."};
        reboot.Options.Add(forceReboot);
        reboot.Validators.Add(result=>
        {
            var target=result.GetValue(nodeTarget);
            if(target!="*"&&(target is null||target.Length!=16||!target.All(Uri.IsHexDigit)))result.AddError("Укажите 16-значный ID узла или * перед reboot: pnt node <id> reboot [-f].");
        });
        reboot.SetAction((result,cancellation)=>execute(result.GetValue(forceReboot)?["node",result.GetValue(nodeTarget)!,"reboot","-f"]:["node",result.GetValue(nodeTarget)!,"reboot"]));
        groups["node"].Subcommands.Add(reboot);
        Group("node invite", "Приглашения в кластер.");
        Leaf("node init", "Создать новый кластер с общим ключом.", [("key", "Общий ключ кластера.")], dispatch:"create cluster", hidden:clustered);
        Leaf("node join", "Отправить заявку на вступление в кластер.", [("ip", "IPv4 действующего узла.")],
            options: [("--fingerprint", "SHA-256 сертификата координатора для подписанного приёма.", false)], dispatch:"connect cluster", hidden:clustered);
        Leaf("node status", "Показать состояние узла и подключения.", flags:["--require-cluster"]);
        Leaf("node identity", "Показать уникальный ID текущего узла.", flags:["--fingerprint"], dispatch:"identity");
        Leaf("node name", "Изменить имя текущего узла.", [("name", "Новое имя.")], dispatch:"name", hidden:!clustered);
        Leaf("node list", "Показать узлы по приоритету, пинг и транспортные маршруты.", [("from?", "ID или имя узла, от лица которого показать пинг.")], flags:["--tap","--interactive","--version","--priority"], dispatch:"nodes", hidden:!clustered);
        Leaf("node routes", "Показать основные и резервные маршруты.", [("node?", "ID, имя или IP конечного узла.")], dispatch:"routes", hidden:!clustered);
        Group("node relay", "Участие узла в транзите; выключенный транзит используется только как резерв.");groups["node relay"].Hidden=!clustered;
        Leaf("node relay on", "Включить обычный транзит (по умолчанию у всех узлов).",[("node?","Узел; по умолчанию текущий. * выбирает все узлы с подтверждением Y/N.")],hidden:!clustered, legacy:"node relay enable");
        Leaf("node relay off", "Использовать узел для транзита только при отсутствии обычного маршрута.",[("node?","Узел; по умолчанию текущий. * выбирает все узлы с подтверждением Y/N.")],hidden:!clustered, legacy:"node relay disable");
        Leaf("node relay status", "Показать режим транзита узла.",[("node?","Узел; по умолчанию текущий. * выбирает все узлы с подтверждением Y/N.")],hidden:!clustered);
        Group("node parent", "Родительский узел размещения."); groups["node parent"].Hidden = !clustered;
        Leaf("node parent set", "Назначить родительский узел.", [("parent", "ID, имя или IP родителя."), ("child?", "Дочерний узел. По умолчанию текущий.")], hidden:!clustered);
        Leaf("node parent clear", "Снять связь с родительским узлом.", [("child?", "Дочерний узел. По умолчанию текущий.")], hidden:!clustered);
        Leaf("node parent show", "Показать родителя узла.", [("child?", "Дочерний узел. По умолчанию текущий.")], hidden:!clustered);
        Group("node children", "Узлы, размещённые на этом хосте."); groups["node children"].Hidden = !clustered;
        Leaf("node children add", "Назначить дочерний узел.", [("child", "ID, имя или IP дочернего узла."), ("parent?", "Родительский узел. По умолчанию текущий.")], hidden:!clustered);
        Leaf("node children remove", "Снять связь с дочерним узлом.", [("child", "ID, имя или IP дочернего узла."), ("parent?", "Родительский узел. По умолчанию текущий.")], hidden:!clustered);
        Leaf("node children list", "Показать дочерние узлы.", [("parent?", "Родительский узел. По умолчанию текущий.")], hidden:!clustered);
        Leaf("node requests", "Показать ожидающие заявки на вступление.", dispatch:"cluster requests", hidden:!clustered);
        Leaf("node accept", "Принять заявку нового узла.", [("id", "ID заявки либо * в кластере без координатора.")],
            options: [("--fingerprint", "Подтверждённый SHA-256 сертификата кандидата.", false)], dispatch:"cluster accept", hidden:!clustered);
        Leaf("node reject", "Отклонить заявку нового узла.", [("id", "ID заявки либо * для всех ожидающих заявок.")], dispatch:"cluster reject", hidden:!clustered);
        Leaf("node kick", "Через координатора запросить добровольный выход узла.", [("node", "ID, имя или IP узла.")], hidden:!clustered);
        Leaf("node remove", "Попросить координатора исключить участника с подписанным отзывом.", [("node", "ID отозванного узла.")], dispatch:"cluster remove", hidden:!clustered);
        Leaf("node leave", "Подтвердить добровольный выход текущего узла координатору.", dispatch:"cluster leave", hidden:!clustered);
        Leaf("node invite create", "Создать приглашение для IP в кластере без координатора.", [("ip", "IPv4 приглашаемого узла.")], dispatch:"cluster add", hidden:!clustered);
        Leaf("node invite accept", "Вступить в кластер по приглашению.", [("invite", "Ключ приглашения.")], dispatch:"accept cluster", hidden:clustered);
        Leaf("node invite list", "Показать выданные приглашения.", dispatch:"cluster invites", hidden:!clustered);
        Leaf("node invite revoke", "Отозвать приглашение.", [("id", "ID приглашения.")], dispatch:"cluster invite revoke", hidden:!clustered);
        Group("node maintenance", "Статус обслуживания текущего узла.");
        Group("node coordinator", "Координатор и административные операции кластера.");
        Leaf("node coordinator status", "Показать режим, координатора и приоритеты узлов.", flags:["--json"]);
        Leaf("node coordinator tickets", "Показать тикеты администратора.", flags:["--json"]);
        Group("node coordinator ticket", "Разрешение тикетов администратора.");
        Leaf("node coordinator ticket resolve", "Закрыть тикет после проверки указанного расхождения.", [("id", "ID тикета.")],
            options: [("--note", "Примечание к решению.", false)]);
        Leaf("node coordinator transfer", "Передать полномочия и действующий план обновления доступному узлу.", [("node", "ID или имя преемника.")]);
        Leaf("node coordinator cancel-transfer", "Отменить ожидающую передачу плана обновления.");
        Group("node coordinator admin-key", "Публичный ключ администратора кластера.");
        Leaf("node coordinator admin-key set", "Закрепить публичный ключ администратора.", [("file", "PEM-файл публичного ключа P-256.")]);
        Leaf("node coordinator admin-key status", "Показать отпечаток закреплённого ключа администратора.");
        Leaf("node coordinator revoke", "Применить подписанный административный отзыв узла.", [("file", "Файл отзыва.")]);
        Leaf("node coordinator prune", "Исключить отозванный узел из подписанного состава.", [("node", "ID отозванного узла.")]);
        Leaf("node coordinator revoke-sign", "Подписать отзыв узла локально.", [("cluster", "ID кластера."), ("node", "ID узла."),
            ("fingerprint", "Отпечаток сертификата узла SHA-256."), ("key", "PEM-файл закрытого ключа P-256."),
            ("file", "Путь для нового JSON-файла.")]);
        Leaf("node coordinator recover", "Применить подписанное назначение преемника отозванного координатора.",
            [("file", "Файл административного восстановления.")]);
        Leaf("node coordinator recover-sign", "Подписать назначение преемника локально.",
            [("revision", "Ревизия отозванного координатора."), ("revocation", "Файл подписанного отзыва."),
             ("node", "ID преемника."), ("fingerprint", "Отпечаток сертификата преемника SHA-256."),
             ("key", "PEM-файл закрытого ключа P-256."), ("file", "Путь для нового JSON-файла.")]);
        Leaf("node coordinator place", "Поместить узел между соседями в таблице приоритетов.",
            [("node", "Перемещаемый узел."), ("after", "Узел с более высоким приоритетом."),
            ("before", "Узел с более низким приоритетом.")]);
        Leaf("node maintenance start", "Объявить обслуживание.", dispatch:"cluster maintenance start");
        Leaf("node maintenance done", "Завершить обслуживание.", dispatch:"cluster maintenance done");
        Group("forward", "Проброс TCP-портов через сеть PNT.");
        Group("ftp", "Файловый FTPS-шлюз к узлам кластера.");
        Group("storage", "Распределённое блочное хранилище PNT.");
        Group("storage volume", "Физические области блочного хранилища.");
        Leaf("storage status", "Показать состояние томов, дедупликацию и репликацию по областям.");
        Leaf("storage reserve", "Показать или изменить резерв этого узла в процентах. По умолчанию 10%.",
            [("percent?", "Процент от 0 до 100.")]);
        Leaf("storage volume list", "Показать настроенные физические области.");
        Leaf("storage volume balance", "Показать или изменить размещение новых блоков на томах этого узла.",
            [("mode?", "same-volume — предпочитать один том (по умолчанию), most-free — выбирать каждый блок по месту, priority — выбирать по приоритету тома.")]);
        Leaf("storage volume add", "Зарегистрировать пустой каталог для блоков.", [("path", "Путь к выделенному каталогу.")],
            [("--limit", "Максимальный объём области.", false), ("--reserve", "Резерв свободного места на томе.", false),
             ("--priority", "Целый приоритет тома. Большее значение предпочтительнее при равных условиях и в режиме priority.", false),
             ("--system-reserve", "Место, зарезервированное для области system.", false)]);
        Leaf("storage volume status", "Показать состояние физической области.", [("storage_id", "ID области.")]);
        Leaf("storage volume limit", "Изменить квоту и резерв физической области.",
            [("storage_id", "ID области."), ("size", "Новая квота в байтах, KiB, MiB или GiB.")],
            [("--reserve", "Новый резерв свободного места на томе.", false),
             ("--system-reserve", "Место, зарезервированное для области system.", false)]);
        Leaf("storage volume mode", "Изменить режим тома. Offline запускает перенос блоков на доступные тома и узлы.",
            [("storage_id", "ID области."), ("mode", "read-write, read-only или offline.")]);
        Leaf("storage volume remove", "Исключить пустую физическую область.",
            [("storage_id", "ID области.")], flags: ["--confirm"]);
        Leaf("storage volume drain", "Перенести очередную порцию блоков на другие локальные тома.",
            [("storage_id", "ID выводимого тома.")], flags: ["--confirm"]);
        Leaf("storage scrub", "Проверить хеши блоков и восстановить локальный индекс.",
            options: [("--volume", "ID проверяемой области. По умолчанию все доступные.", false)]);
        Group("storage area", "Логические области файловой системы PNT Storage.");
        Group("storage mount", "Точки монтирования логических областей.");
        var storageMount = groups["storage mount"];
        var mountArea = new Argument<string>("area") { Arity = ArgumentArity.ZeroOrOne, Description = "Имя области для монтирования." };
        var namedMountArea = new Option<string>("--area") { Description = "Имя области, включая имена, совпадающие с командами." };
        storageMount.Arguments.Add(mountArea);
        storageMount.Options.Add(namedMountArea);
        storageMount.SetAction((result, _) => execute(["storage", "mount", "enable", result.GetValue(mountArea) ?? result.GetValue(namedMountArea) ??
            throw new ArgumentException("Укажите имя области для монтирования.")]));
        Leaf("storage mount status", "Показать состояние монтирования областей.");
        Leaf("storage unmount", "Размонтировать область на этом узле.", [("area", "Имя области.")]);
        Group("storage versions", "Неизменяемые версии файлов и разрешение конфликтов.");
        Group("storage trash", "Просмотр, восстановление и очистка корзины области.");
        var areaOption = ("--area", "Имя логической области. По умолчанию general.", false);
        Leaf("storage gc", "Проверить локальные ссылки или убрать временные файлы блоков.",
            options: [areaOption], flags: ["--dry-run", "--temporary"]);
        var versionOption = ("--version", "ID читаемой версии.", false);
        Group("storage node", "Доступ узлов PNT к локальным областям Storage.");
        Leaf("storage node list", "Проверить возможности и доступность допущенных узлов.");
        Leaf("storage node admit", "Разрешить узлу чтение блоков указанной области.",
            [("node_id", "ID узла PNT.")], [areaOption], ["--sync"]);
        Leaf("storage node revoke", "Отозвать у узла право чтения области.",
            [("node_id", "ID узла PNT.")], [areaOption]);
        Group("storage sync", "Обмен журналом Storage с допущенными узлами.");
        var syncNodeOption = ("--node", "Ограничить операцию указанным узлом.", false);
        Leaf("storage sync status", "Показать допущенных участников и известные границы журнала.", options: [syncNodeOption], flags: ["--json"]);
        Leaf("storage sync start", "Запросить недостающие операции журнала.", options: [syncNodeOption]);
        Leaf("storage sync snapshot", "Сохранить подписанный снимок журнала области.", [("file", "Путь к файлу снимка.")], [areaOption]);
        Leaf("storage sync restore", "Проверить снимок журнала и применить недостающие операции.", [("file", "Файл снимка.")]);
        var replicaPath = ("--path", "Путь к файлу. По умолчанию проверяются области.", false);
        Leaf("storage replicate", "Проверить очередную порцию реплик и сохранить недостающие копии.", options: [areaOption, replicaPath]);
        Leaf("storage repair", "Восстановить локальные копии блоков из проверенных источников.", options: [areaOption, replicaPath]);
        Group("storage policy", "Политика размещения области, каталога или файла.");
        var policyPath = ("--path", "Путь в области. По умолчанию корень.", false);
        Leaf("storage policy show", "Показать действующую политику.", [("area", "Имя области.")], [policyPath]);
        Leaf("storage policy priority", "Задать приоритет репликации файла или папки.",
            [("area", "Имя области."), ("priority", "High, Medium или Low.")], [policyPath],
            ["--recursive"]);
        Leaf("storage policy set", "Настроить минимум и цель размещения.", [("area", "Имя области."), ("policy", "Имя политики.")],
            [policyPath, ("--minimum", "Минимум независимых копий.", false), ("--target", "Цель фонового восстановления.", false)]);
        Leaf("storage policy clear", "Вернуть наследование политики.", [("area", "Имя области.")],
            [("--path", "Путь к локальному правилу, / для корня.", true)]);
        Leaf("storage area list", "Показать локально известные области.");
        Leaf("storage area status", "Показать настройки области.", [("area", "Имя области.")]);
        Leaf("storage area create", "Создать пользовательскую область.", [("name", "Имя области.")],
            [("--policy", "capacity, balanced, protected или strict.", false)]);
        Leaf("storage area join", "Подключить пользовательскую область, предоставленную другим узлом.",
            [("node_id", "Узел с областью."), ("area", "Имя области.")]);
        Leaf("storage area remove", "Исключить пустую пользовательскую область.",
            [("area", "Имя области.")], flags: ["--confirm"]);
        Leaf("storage ls", "Показать содержимое каталога или указанный файл.",
            [("path?", "Путь в области или путь на диске PNT в Windows.")],
            [areaOption, ("--color", "Режим цвета auto, always или never. По умолчанию auto.", false)],
            ["--all", "--almost-all", "--directory", "--long", "--human-readable", "--one-per-line", "--time", "--size", "--reverse", "--json"]);
        Leaf("storage stat", "Показать свойства файла или каталога.", [("path", "Путь в области.")], [areaOption]);
        Leaf("storage mkdir", "Создать каталог.", [("path", "Путь нового каталога.")], [areaOption]);
        Leaf("storage read", "Прочитать поток файла или диапазон.", [("path", "Путь к файлу.")],
            [areaOption, versionOption, ("--offset", "Смещение в байтах.", false), ("--length", "Длина в байтах.", false),
             ("--output", "Путь локальной копии. По умолчанию stdout.", false)]);
        Leaf("storage write", "Опубликовать новую версию из локального файла.",
            [("local_file", "Источник на локальной машине."), ("path", "Путь назначения в области.")],
            [areaOption, ("--base", "ID базовой версии.", false)], ["--new"]);
        Leaf("storage import", "Импортировать содержимое каталога через ядро PNT Storage.",
            [("local_directory", "Каталог с исходными файлами."), ("path", "Существующий или новый каталог назначения.")],
            [areaOption], ["--dry-run"]);
        Leaf("storage move", "Переместить или переименовать объект внутри области.",
            [("source", "Исходный путь."), ("destination", "Путь назначения.")], [areaOption]);
        Leaf("storage copy", "Скопировать файл внутри области.",
            [("source", "Исходный путь."), ("destination", "Путь назначения.")], [areaOption, versionOption]);
        Leaf("storage remove", "Переместить объект из дерева пользовательской области в корзину.",
            [("path", "Путь к объекту.")], [areaOption], ["--recursive", "--confirm"]);
        Leaf("storage trash list", "Показать объекты в корзине области.", options: [areaOption], flags: ["--json"]);
        Leaf("storage trash restore", "Восстановить объект на прежнее место или по указанному пути.",
            [("id", "ID объекта в корзине.")], [areaOption, ("--to", "Путь назначения в той же области.", false)]);
        Leaf("storage trash purge", "Безвозвратно удалить объект из корзины.",
            [("id", "ID объекта в корзине.")], [areaOption], ["--confirm"]);
        Leaf("storage trash empty", "Безвозвратно удалить всё содержимое корзины области.",
            options: [areaOption], flags: ["--confirm"]);
        Leaf("storage versions list", "Показать версии файла.",
            [("path", "Путь к файлу.")], [areaOption], ["--deleted"]);
        Leaf("storage versions restore", "Опубликовать сохранённую версию по указанному пути.",
            [("version_id", "ID версии."), ("path", "Путь назначения.")], [areaOption]);
        Leaf("storage versions resolve", "Разрешить конфликт выбором версии.",
            [("path", "Путь к файлу.")], [areaOption, ("--use", "ID выбранной версии. Для одинаковых версий можно опустить.", false)]);
        Group("pki", "Состояние и управление центром сертификации PNT.");
        Leaf("pki status", "Показать состояние ЦС и сертификатов служб.", flags: ["--json"]);
        Leaf("pki revoke", "Отозвать текущий сертификат службы узла на главном координаторе.",
            [("node_id", "16-значный ID узла."), ("profile", "Профиль acp или ftps.")]);
        Leaf("pki rotate-root", "Начать замену корневого сертификата на главном координаторе.",
            [("mode", "planned для плановой замены или compromised при компрометации ключа.")]);
        Group("tap", "Внутренняя Ethernet-сеть узлов PNT.");
        Group("cache", "Кэш компонентов PNT на узлах кластера.");
        Leaf("cache publish", "Подписать и опубликовать файл компонента.", [("name", "Имя и версия компонента."), ("file", "Файл компонента.")]);
        Leaf("cache fetch", "Получить компонент из сети PNT.", [("name", "Имя и версия компонента."), ("destination", "Путь назначения.")]);
        Leaf("cache warm", "Подготовить зависимости TAP и прокси в кэше.", [("target", "Платформа комплекта.")]);
        Leaf("cache web-publish", "Опубликовать комплект веб-панели в PNT Storage.",
            [("revision", "SHA Git или installed."), ("archive", "Архив веб-панели.")]);
        Leaf("cache web-publish-directory", "Собрать и опубликовать статику веб-панели в PNT Storage.",
            [("revision", "SHA Git или installed."), ("path", "Каталог web.")]);
        Leaf("cache release-get", "Получить комплект релиза через PNT.", [("revision", "SHA Git, announced или installed."),
            ("target", "Платформа комплекта."), ("destination", "Путь для сохранения архива."), ("event?", "ID события автообновления.")]);
        Leaf("cache release-resolve", "Получить комплект Debian из PNT или доверенного источника релизов.", [("revision", "SHA Git или installed."),
            ("target", "Платформа Debian."), ("destination", "Путь для сохранения архива.")]);
        Leaf("cache release-seed", "Сохранить на этом узле полные комплекты для всех поддерживаемых платформ Debian.", [("revision", "SHA Git или installed.")]);
        Leaf("cache release-version", "Показать SHA для события обновления.", [("event", "ID события автообновления.")], hidden:true);
        Leaf("cache release-publish", "Упаковать и опубликовать готовую сборку PNT.", [("revision", "SHA Git."),
            ("target", "Платформа комплекта."), ("binary", "Готовый бинарник PNT."), ("source", "Каталог исходников PNT."),
            ("apt?", "Каталог пакетов Debian для офлайн-установки.")]);
        Group("proxy", "Маршрутизация отдельных ресурсов через узлы PNT.");
        foreach (var action in new[] { "add", "remove" })
            Leaf("proxy " + action, action == "add" ? "Добавить выход после существующих выходов для назначения." : "Удалить выход для назначения.",
                [("destination", action == "add" ? "Домены, маски, IP или подсети CIDR через запятую." : "Домен, маска *.example.com, IP или подсеть CIDR."), ("node_id", "Узел выхода."),
                    ("target_node_id?", "Узел применения правила. По умолчанию текущий.")]);
        Group("proxy priority", "Настроить порядок узлов выхода.");
        Leaf("proxy priority up", "Поднять выход на одну позицию для указанного назначения.",
            [("destination", "Домен, маска *.example.com, IP, подсеть CIDR или «Group: имя»."), ("node_id", "Узел выхода.")], dispatch: "proxy priority-up");
        Leaf("proxy priority down", "Опустить выход на одну позицию для указанного назначения.",
            [("destination", "Домен, маска *.example.com, IP, подсеть CIDR или «Group: имя»."), ("node_id", "Узел выхода.")], dispatch: "proxy priority-down");
        Leaf("proxy list", "Показать сохранённые правила.", [("target_node_id?", "Узел применения правила. По умолчанию текущий.")],
            options: [("--out", "Показать правила только для указанного узла выхода.", false)]);
        Leaf("proxy on", "Включить проксирование на текущем узле.", legacy:"proxy enable");
        Leaf("proxy off", "Выключить проксирование, сохранив правила.", legacy:"proxy disable");
        Leaf("proxy status", "Показать состояние проксирования на текущем узле.");
        Leaf("proxy trace", "Показать события проксирования в реальном времени.");
        Group("proxy dns", "Интеграция DNS прокси с локальным резолвером.");
        Leaf("proxy dns bind", "Вывести зоны пересылки для BIND9 на текущем Linux-узле.", dispatch: "proxy dns-bind");
        Leaf("proxy tracetest", "Показать исходящие TCP- и UDP-адреса локального процесса.",
            [("pid", "Числовой ID процесса.")]);
        Group("proxy group", "Общие для кластера группы проксирования.");
        groups["proxy group"].Arguments.Add(proxyGroupName);
        Leaf("proxy group create", "Создать группу.", [("name", "Имя группы.")]);
        Leaf("proxy group remove", "Удалить группу со всех узлов.", [("name", "Имя группы.")]);
        Group("proxy group address", "Адреса группы.");
        Group("proxy group node", "Назначения группы на узлах.");
        Group("proxy group node priority", "Порядок выходов группы на узле.");
        foreach (var action in new[] { "add", "remove" })
        {
            Leaf("proxy group address " + action, action == "add" ? "Добавить адрес в группу." : "Удалить адрес из группы.",
                [("destination", action == "add" ? "Домены, маски, IP или подсети CIDR через запятую." : "Домен, маска *.example.com, IP или подсеть CIDR.")]);
            Leaf("proxy group node " + action, action == "add" ? "Назначить группу с указанным выходом." : "Удалить выход группы с узла.",
                [("exit_node_id", "Узел выхода."), ("target_node_id?", "Узел применения группы. По умолчанию текущий.")]);
        }
        Leaf("proxy group address list", "Показать адреса группы.");
        Leaf("proxy group node list", "Показать узлы применения, выходы и приоритеты группы.");
        foreach (var direction in new[] { "up", "down" })
            Leaf("proxy group node priority " + direction, direction == "up" ? "Поднять выход группы на одну позицию." : "Опустить выход группы на одну позицию.",
                [("exit_node_id", "Узел выхода."), ("target_node_id?", "Узел применения группы. По умолчанию текущий.")]);
        Leaf("tap status", "Показать состояние TAP.", [("id?", "ID узла.")]);
        Leaf("tap address", "Получить TAP-адрес узла и состояние его применения в JSON.", [("id", "ID узла.")], flags: ["--json"]);
        Leaf("tap map", "Получить карту TAP-адресов и последнее изменение в JSON.", flags: ["--json"]);
        Leaf("tap watch", "Наблюдать подтверждённые смены TAP-адреса в JSON Lines.", [("id?", "ID узла. По умолчанию текущий узел.")]);
        Leaf("tap restart", "Перезапустить TAP на текущем узле.");
        Leaf("tap on", "Включить TAP или сменить его подсеть без смены номеров узлов.", options: [("--subnet", "IPv4-подсеть /24. По умолчанию последняя сохранённая или 37.0.0.0/24.", false)], legacy:"tap enable");
        Leaf("tap off", "Выключить TAP, сохранив адресацию.", legacy:"tap disable");
        Leaf("ftp on", "Включить FTPS на всех узлах: TCP 440, пассивный диапазон 44100–44131.", legacy:"ftp enable");
        Leaf("ftp off", "Выключить FTPS на всех узлах и закрыть сеансы.", legacy:"ftp disable");
        Leaf("ftp status", "Показать настройки FTPS и сертификат текущего узла.");
        Group("web", "Веб-интерфейс всех узлов кластера.");
        Group("cesium", "Датасеты Cesium ion на глобусе.");
        Leaf("cesium token", "Сохранить токен Cesium ion; без аргумента — скрытый ввод. clear удаляет токен.", [("token?", "Токен Cesium ion либо clear.")]);
        Leaf("cesium add", "Подключить датасет по ID Cesium ion.", [("id", "Числовой ID ассета."),("name?", "Отображаемое имя.")]);
        Leaf("cesium remove", "Удалить датасет с глобуса.", [("id", "ID ассета.")]);
        Leaf("cesium on", "Включить датасет.", [("id", "ID ассета.")], legacy:"cesium enable");
        Leaf("cesium off", "Выключить датасет.", [("id", "ID ассета.")], legacy:"cesium disable");
        Leaf("cesium list", "Показать подключённые датасеты.");
        Leaf("cesium status", "Показать состояние настройки Cesium без токена.");
        Group("vpn", "VPN-серверы и доступ клиентов.");
        Leaf("vpn status", "Показать состояние AmneziaWG и клиентов на узле.", [("node", "ID, имя или IP узла.")]);
        Leaf("vpn start", "Запустить выбранную конфигурацию AmneziaWG.", [("node?", "Узел; по умолчанию текущий.")]);
        Leaf("vpn stop", "Остановить выбранную конфигурацию AmneziaWG.", [("node?", "Узел; по умолчанию текущий.")]);
        Leaf("vpn restart", "Перезапустить выбранную конфигурацию AmneziaWG.", [("node?", "Узел; по умолчанию текущий.")]);
        Group("vpn server", "Установка и управление VPN-серверами.");
        Group("vpn client", "Управление VPN-клиентами и их правами.");
        Group("vpn client notif", "Уведомления VPN-клиентов.");
        Leaf("vpn client notif send", "Отправить уведомление VPN-клиентам.", [("client", "ID, имя или селектор клиентов."), ("message", "Текст уведомления.")]);
        Leaf("vpn client notif list", "Показать отправленные уведомления и их получателей.");
        Leaf("ping", "Измерить пинг до внешнего адреса со всех доступных узлов.", [("host", "IPv4 или домен назначения.")]);
        Leaf("install", "Установить PNT локально или на удалённом сервере.", options:
            [("-r", "SSH-адрес удалённого сервера, например root@192.0.2.1.", false),
             ("--package", "Путь к готовому комплекту для удалённой установки.", false)]);
        Group("update", "Управление обновлением PNT через координатора. Без аргументов показывает состояние.");
        var update = groups["update"];
        var updateCheck = new Option<bool>("--check") { Description = "Сокращение для pnt update check." };
        update.Options.Add(updateCheck);
        update.SetAction((result, _) => execute(["update", result.GetValue(updateCheck) ? "check" : "status"]));
        Leaf("update status", "Показать состояние кластера, комплектов и узлов, а также последние успешные операции.");
        Leaf("update logs", "Показать журнал ошибок обновления у координатора.");
        Leaf("update check", "Узнать установленную версию PNT и проверить доступную версию у координатора.");
        Leaf("update prepare", "Поручить координатору подготовить и опубликовать комплекты без установки.");
        Leaf("update start", "Отправить координатору заявку на обновление кластера.");
        Leaf("update abort", "Отменить операцию, пока установка на узлах не началась.");
        Leaf("update resolve", "Подтвердить восстановление узла, который был пропущен при обновлении.",
            [("node", "ID или имя восстановленного узла.")]);
        foreach (var command in update.Subcommands)
            command.Validators.Add(result =>
            {
                if (result.GetResult(updateCheck) is { Implicit: false })
                    result.AddError("Используйте pnt update --check отдельно от подкоманд.");
            });
        Leaf("serve", "Запустить фоновую службу узла.");
        Leaf("web on", "Включить веб-интерфейс на порту 8016. Пароль запрашивается отдельно.", legacy:"web enable");
        Leaf("web off", "Отключить веб-интерфейс и сбросить пароль.", legacy:"web disable");
        Leaf("forward add", "Создать проброс TCP-порта.", options:
        [
            ("--listen", "Узел входа и порт: <node>:<port> или *:<port>.", true),
            ("--to", "Назначение: <node|IPv4>:<port> или *:<port>.", true),
            ("--via", "Узел выхода или *; обязателен для внешнего IP.", false),
            ("--proto", "Протокол проброса; поддерживается tcp.", false)
        ]);
        Leaf("forward list", "Показать все активные пробросы.");
        Leaf("forward show", "Показать свойства проброса.", [("id", "ID правила.")]);
        Leaf("forward remove", "Удалить проброс порта.", [("id", "ID правила.")]);
        Leaf("vpn server install", "Установить AmneziaWG, выбрать конфигурацию и разрешить узел как VPN-сервер.", [("node", "ID или имя узла Debian Linux.")]);
        Leaf("vpn server rename", "Изменить отображаемое имя VPN-сервера у клиентов.", [("node", "ID или имя узла."), ("name", "Новое отображаемое имя VPN-сервера.")]);
        Leaf("vpn server remove", "Исключить узел из каталога VPN.", [("node", "ID или имя узла.")]);
        Leaf("vpn server list", "Показать разрешённые VPN-серверы.");
        Leaf("vpn server status", "Состояние VPN и накопительная статистика подключений, клиентов и маршрутов.", [("node", "ID, имя или IP выходного узла.")]);
        var vpnServer = groups["vpn server"];
        var splitTarget = new Argument<string>("server") { Arity = ArgumentArity.ZeroOrOne, Description = "Сервер указывается перед split." };
        vpnServer.Arguments.Add(splitTarget);
        foreach (var command in vpnServer.Subcommands)
            command.Validators.Add(result =>
            {
                if (result.GetValue(splitTarget) is not null) result.AddError("Сервер перед подкомандой указывается только для split.");
            });
        Group("vpn server split", "Политика раздельного туннелирования: pnt vpn server <server> split <команда>.");
        foreach (var (name, action) in new (string Name, string Action)[]
            { ("on", "enable"), ("off", "disable"), ("set", "set"), ("add", "add"), ("remove", "remove"),
              ("show", "show"), ("enable", "enable"), ("disable", "disable") })
        {
            var command = new Command(name, action switch
            {
                "enable" => "Включить выбранный режим.",
                "disable" => "Отключить политику, сохранив список.",
                "set" => "Заменить список адресов.",
                "add" => "Добавить адреса в список.",
                "remove" => "Удалить точные записи из списка.",
                _ => "Показать режим и список адресов."
            }) { Hidden = name is "enable" or "disable" };
            var mode = action == "enable" ? new Argument<string>("mode")
            {
                Arity = ArgumentArity.ExactlyOne,
                Description = "all-except или only-listed."
            } : null;
            Argument<string[]>? values = action is "set" or "add" or "remove"
                ? new("address")
                {
                    Arity = action == "set" ? ArgumentArity.ZeroOrMore : ArgumentArity.OneOrMore,
                    Description = "IP, подсети CIDR или домены."
                } : null;
            if (mode is not null) command.Arguments.Add(mode);
            if (values is not null) command.Arguments.Add(values);
            command.Validators.Add(result =>
            {
                if (result.GetValue(splitTarget) is null) result.AddError("Укажите сервер перед split.");
                if (mode is not null && result.GetValue(mode) is not ("all-except" or "only-listed"))
                    result.AddError("Укажите all-except или only-listed.");
            });
            command.SetAction((result, _) => execute(["vpn", "server", result.GetValue(splitTarget)!, "split", action,
                .. (mode is not null ? [result.GetValue(mode)!] : values is null ? [] : result.GetValue(values) ?? [])]));
            groups["vpn server split"].Subcommands.Add(command);
        }
        Leaf("vpn client create", "Создать клиента и экспортировать подписанный профиль доступа.", [("name", "Уникальное имя клиента.")],
            [("--servers", "VPN-узлы: id1,id2 или *,-id для всех кроме указанных. Требуется Y/N.", true), ("--out", "Путь нового файла .pnt; существующий файл не перезаписывается.", true)]);
        Leaf("vpn client get", "Выгрузить профиль доступа клиента в консоль или файл.", [("client", "ID или имя клиента.")],
            [("--out", "Путь нового файла .pnt; без параметра профиль выводится в консоль.", false)]);
        Leaf("vpn client list", "Показать VPN-клиентов и состояние доступа.");
        Leaf("vpn client rename", "Переименовать VPN-клиента, сохранив его идентичность и права.", [("client", "ID или имя клиента."),("new_name", "Новое уникальное имя клиента.")]);
        Leaf("vpn client show", "Показать свойства и права клиента.", [("client", "ID или имя клиента.")]);
        Leaf("vpn client on", "Разрешить клиентам VPN-серверы. Селекторы требуют Y/N.", [("client", "ID/имя, список через запятую или *,-client_id."), ("node", "VPN-серверы: ID/имя, список или *,-node_id,-node2_id.")], legacy:"vpn client allow");
        Leaf("vpn client off", "Запретить клиенту VPN-сервер.", [("client", "ID или имя клиента."), ("node", "ID или имя сервера.")], legacy:"vpn client deny");
        Leaf("vpn client unbind", "Сбросить привязку устройства; следующее подключение привяжет новое устройство.", [("client", "ID клиента.")]);
        Leaf("vpn client revoke", "Отозвать доступ клиента ко всем серверам.", [("client", "ID или имя клиента.")]);
        Leaf("vpn client handshake", "Показать рукопожатие и счётчики трафика клиента.", [("client", "ID или имя клиента."), ("node?", "Проверять только указанный сервер.")]);
        var shell = new Command("sh", "Выполнить команду на узле с потоковой передачей вывода. Аргументы после узла передаются удалённой оболочке без разбора.");
        shell.Arguments.Add(new Argument<string>("node") { Description = "ID/имя узла либо селектор *, id1,id2, *,-id; требуется Y/N." });
        shell.Arguments.Add(new Argument<string[]>("command") { Description = "Команда и её аргументы.", Arity = ArgumentArity.OneOrMore });
        shell.Options.Add(new Option<bool>("--interactive", "-i") { Description = "Интерактивный терминал одного узла; несовместим с селекторами." });
        shell.SetAction((result, cancellation) => execute(["sh", .. result.Tokens.Select(t => t.Value).Skip(1)]));
        root.Subcommands.Add(shell);
        return root;
    }
}
