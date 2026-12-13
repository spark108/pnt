# PNT VPN clients

VPN clients use a separate identity and authorization registry. They are not cluster members, do not appear in the node topology, cannot relay traffic, and cannot execute shell commands or manage forwarding rules. The Windows client imports one signed PNT profile and retrieves its current permitted VPN servers when Connect is clicked.

## Register a server

Update the participating PNT nodes before using VPN client transport, including transit nodes. On a cluster administrator terminal:

```sh
pnt vpn server install node-name
pnt vpn server list
```

Registration probes the destination through PNT's verified routes. The first adapter supports AmneziaWG on Linux/Debian, either a native `awg` interface or an `amnezia-awg` / `amnezia-awg2` Docker container. Python 3 is required on that node and is installed by `pnt.sh`.

Installation lists existing AmneziaWG configurations and offers a choice or creation of a new server. Native discovery checks `/etc/amnezia/amneziawg`, `/etc/amneziawg`, and `/opt/amnezia/awg`. Ordinary WireGuard and its `wg` binary are not supported. Docker discovery reads configurations from `/opt/amnezia/awg` and uses the selected interface and published IPv4 UDP port. The selected provider is persisted, so multiple providers can coexist. IPv4 server addresses and client subnets are supported.

PNT installs AmneziaWG when needed or attaches an existing selected configuration, then adds managed peers to that service. It preserves existing unmanaged peers, allocates unused client addresses, and persists PNT-managed profiles under the node's `data/vpn` directory. Back up that directory along with the PNT database and node certificate.

## Issue client access

```sh
pnt vpn client create alice --servers node-name,another-node --out alice.pnt
pnt vpn client list
pnt vpn client show alice
pnt vpn client on alice another-node
pnt vpn client off alice another-node
pnt vpn client handshake alice
pnt vpn client handshake alice node-name
pnt vpn client revoke alice
pnt vpn server remove node-name
```

The exported profile contains a private client identity and trusted bootstrap node certificate fingerprints. Treat it as a credential; issue a different client identity for each device. Private profile identities are not stored in the replicated client registry. The profile contains an initial server list, while the server-side registry determines current permissions. Reimporting is not required when an administrator changes the list.

Handshakes are read from AmneziaWG itself, matched using the PNT-managed VPN public key. The output distinguishes a missing profile, no successful handshake, and an unavailable server. Counters are from the VPN server's perspective.

`pnt vpn client list` adds connection status and mode after the existing access state and server count: `подключён  прямое`, `подключён  транспорт`, or `отключён  —`. If a client is connected to different servers by both modes, both are listed. The command requests a batch of managed-peer statistics from each relevant server in parallel, with a 12-second overall deadline. An unavailable server produces `неизвестно` unless another server confirms an active connection. Update the administrator CLI and VPN servers to use this status API.

A peer is considered connected when AmneziaWG reports a handshake within the last 180 seconds. AmneziaWG has no immediate disconnect event, so a disconnected client may retain this status until the handshake expires. Transport mode is based on traffic forwarded through an open PNT exit session; opening an idle standby relay does not count as transport traffic. The status is observed from the exit servers and does not require a client application update.

Removing a server or denying/revoking a client triggers peer removal on the target. Each registered node also reconciles its local PNT-managed peers in the background. Offline targets report pending removal; previously issued direct VPN configurations cannot be considered invalidated until the target applies peer removal. A revoked PNT identity cannot fetch new configurations or open new PNT transport sessions.

## Windows client

Import the `.pnt` file once. Every click on Connect loads the current permitted server catalog and opens the exit-server picker. PNT obtains or creates the VPN profile on the selected destination. The native VPN configuration is generated automatically and never imported manually by the user.

The exit-server picker in PntVPN for Windows and Android shows a load percentage next to each server. PNT takes the higher available value of recent average CPU utilization and current RAM utilization. The authenticated catalog carries readings for exits allowed by the profile, using signed sensor data from those nodes. PntVPN refreshes the readings while the picker is open and shows `—` when a fresh reading is unavailable. Use the percentage together with latency when choosing an exit.

The transport initially sends VPN UDP packets directly to the exit server. A successful new handshake, queried from that server, confirms the direct path. If it fails, PNT creates a tunnel using its cached/discovered cluster routes. VPN packets retain their datagram boundaries and travel to the selected server's VPN port. Initial direct-path verification takes approximately ten seconds. Outer control and transport destination addresses bypass the VPN to prevent routing loops.

Cluster hops prefer persistent certificate-pinned QUIC connections over UDP 442; TCP 442 remains the fallback. VPN datagrams retain their boundaries inside reliable QUIC streams, rather than using QUIC DATAGRAM. A lost packet can still delay its own VPN stream, while independent command and forwarding streams continue. The restricted VPN-client entry connection remains TLS over TCP. The client maintains a standby relay when another entry node is available and reconnects transport without replacing the VPN interface or keys; this does not preserve an exit server's NAT state if that server fails.

Android 5.1.0.7 also negotiates an end-to-end relay heartbeat with the entry and exit PNT services. The client probes every three seconds and replaces a channel with no replies or received data for 15 seconds, including a channel whose TCP socket has not reported an error. Idle standby channels are checked too. Heartbeats are handled by PNT and are not sent to AmneziaWG or counted as VPN traffic. Older services retain the previous framing until the entry and exit are updated. Install the new Android APK and update PNT nodes to enable this recovery mechanism.

The PNT-only client has no Premium/Free, SSH server setup, ordinary VPN-key/file/QR import, official gateway backend, website menu or official update checks. The imported PNT identity is stored in encrypted application settings. Reset Access Profile removes it locally and permits importing a replacement; it does not revoke the server-side identity.

## Regression checks

```sh
dotnet run --project tests/VpnChecks -c Release
python3 scripts/tests/VpnChecks/adapter_checks.py
```

The .NET check uses an isolated random listener port and temporary state, exercises real TLS client authorization, privilege isolation, profile signatures, revocation and a real UDP round trip. Adapter checks exercise native and Docker command paths with simulated VPN backends, profile reuse, address allocation, handshake counters and peer removal without modifying installed VPN services.

### Повторная выгрузка профиля клиента

```sh
pnt vpn client get user01
pnt vpn client get user01 --out=file.pnt
```

Принимается имя или ID клиента. Без `--out` в stdout выводится только JSON профиля, пригодный для импорта. С `--out` создаётся новый файл с ограниченными правами; существующий файл не перезаписывается. ID и ключ клиента сохраняются, перечень узлов и разрешённых VPN-серверов берётся из текущего состояния кластера.

Для новых клиентов закрытый ключ хранится в реестре в зашифрованном виде (AES-GCM с ключом, производным от общего ключа кластера) и синхронизируется между узлами. Все узлы должны быть обновлены. Экспорт разрешён администраторам PNT; отозванного клиента выгрузить нельзя. Профиль содержит закрытый ключ доступа.

У ранее созданных клиентов закрытый ключ был только в исходном `.pnt`-файле: без него повторная выгрузка такого клиента невозможна. Команда сообщает об этом и не меняет его ID или действующие подключения.

### Привязка профиля к устройству

Новый профиль не привязан. Просмотр каталога не занимает профиль; первый запрос подключения (`ensure`) атомарно закрепляет его за ключом устройства. Android хранит этот ключ в Android Keystore, Windows — в CNG без разрешения экспорта. В `.pnt` ключ устройства не входит. Скопированный профиль на другом устройстве отклоняется. Одноразовая подпись привязана к запросу, клиенту и выбранному серверу.

```sh
pnt vpn client unbind <id>
```

Команда сбрасывает привязку и деавторизует активную сессию: на VPN-серверах удаляются выданные AmneziaWG-ключи этого клиента, транспорт закрывается, а клиент прекращает VPN при следующей проверке авторизации (обычно до 15 секунд плюс время запроса). Следующее подключение может привязать профиль к новому устройству. Сброс не запрещает прежнему устройству привязаться повторно, если оно подключится первым; для полного запрета используйте `pnt vpn client revoke`.

Узлы PNT реплицируют привязки и поколения сессий. Любой узел с локальной копией может вернуть список выходов и разрешить подключение без кворума. Пока узлы изолированы, они используют последние известные права и привязки. При обмене побеждает запись с большей ревизией. При равных ревизиях приоритет у сброса, а однотипные изменения упорядочиваются по идентификатору поколения. VPN-сервер при сверке удаляет ключи, выданные для прежнего поколения.

Обновите узлы PNT и дождитесь репликации привязок с исходных узлов перед их выключением. Для профилей, выданных до появления привязки, один раз выполните `unbind`, чтобы создать реплицируемую запись и отозвать старые VPN-ключи. Прежний `.pnt` остаётся пригоден для импорта.

Защита рассчитана на передачу `.pnt` отдельно от устройства. До первой привязки профиль может занять его первый обладатель. Переустановка приложения/ОС с потерей системного ключа требует `unbind`. Это не предотвращает намеренную передачу готовой конфигурации AmneziaWG, извлечённой с уже авторизованного устройства, или проксирование через него.
