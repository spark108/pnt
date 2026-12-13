# Скрипты PNT

Для сборки из корня используйте `dotnet build src/pnt.csproj`. В Visual Studio
открывайте [src/pnt.csproj](../../src/pnt.csproj). MSBuild создаёт каталоги
`src/bin/` и `src/obj/`.

Установщики [pnt.sh](../../pnt.sh), [pnt.bat](../../pnt.bat) и [pnt.ps1](../../pnt.ps1),
а также [файл службы systemd](../../pnt.service) находятся в корне репозитория.
Вспомогательные файлы находятся в [scripts](../../scripts).

| Рабочий каталог | Linux | Windows PowerShell |
| --- | --- | --- |
| Корень репозитория | `sh ./pnt.sh --help` | `.\pnt.bat --help` |
| `scripts/` | `sh ../pnt.sh --help` | `..\pnt.bat --help` |

Скрипты разработчика находятся в `scripts/tools/`. Их можно запустить из корня,
например `python scripts/tools/build-proxy-packets.py --help`, или из `scripts/`
как `python tools/build-proxy-packets.py --help`. Они находят исходники по своему
пути. Скрипты проверок лежат в `scripts/tests/`, а проекты .NET в `tests/`.

Комплект Linux содержит `pnt.sh` и `deploy/pnt.service`, комплект Windows содержит
`pnt.bat` и `deploy/pnt.ps1`. Такая структура совместима с установщиками предыдущих
версий.
