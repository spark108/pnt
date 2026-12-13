#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPOSITORY=https://github.com/spark108/pnt.git
INSTALL_DIR=/opt/pnt
BIN=$INSTALL_DIR/pnt
LINK=/usr/local/bin/pnt
UNIT=/etc/systemd/system/pnt.service
SOURCE_FILE=/etc/pnt/source-dir
INVOKER_FILE=/etc/pnt/invoker
OPERATIONS=/var/lib/pnt/operations

usage() {
    cat <<'EOF'
Usage: sudo ./pnt.sh <command>

  install                 Install PNT on this Debian server
  install --package FILE  Install from a verified PNT release kit
  install -r root@ip      Install on another server and prepare cluster enrollment
  install -r root@ip --package FILE
                          Transfer a local release kit to the remote server
  update                  Request an update plan from the PNT coordinator
  update --local-only --package FILE
                          Update just this server from a verified local kit
  update --cold [--coordinator-config FILE]
                          Update an already stopped node from the local Git checkout
                          and initialize or import its coordinator assignment
  update --cold --cold-inventory FILE
                          Initialize the first coordinator and submit its follower inventory
  update --cold --retire-wave SHA [--cold-inventory FILE]
                          Initialize the first coordinator and retire the legacy wave for this full Git SHA
  update --cold --coordinator-config FILE --package FILE --revision SHA --sha256 DIGEST
                          Update an already stopped follower from a verified local kit
  update --check          Check GitHub without installing or stopping the service
  start                   Start pnt.service
  stop                    Stop pnt.service
  restart                 Restart pnt.service
  status                  Show service and recent operation status

Install and update run in a background systemd unit. The terminal shows a
progress dialog and live log; closing it does not stop the operation.
Repository: https://github.com/spark108/pnt.git
EOF
}

die() { printf 'pnt.sh: %s\n' "$*" >&2; exit 1; }
require_root() { [ "$(id -u)" -eq 0 ] || die 'Run with sudo or as root.'; [ "$(uname -s)" = Linux ] || die 'Debian Linux is required.'; }
require_command() { command -v "$1" >/dev/null 2>&1 || die "Missing command: $1"; }
require_wave_revision() {
    [ "${#1}" -eq 40 ] || die 'Specify the full lowercase Git SHA of the legacy wave.'
    case "$1" in *[!0123456789abcdef]*) die 'Specify the full lowercase Git SHA of the legacy wave.' ;; esac
}
require_access() { [ "$(id -u)" -eq 0 ] || id -Gn | tr ' ' '\n' | grep -qx pnt || die 'Only root or members of pnt may use PNT.'; }
invoker() { printf '%s\n' "${PNT_INVOKER:-${SUDO_USER:-root}}"; }
as_invoker() { if [ "$(invoker)" = root ]; then "$@"; else runuser -u "$(invoker)" -- "$@"; fi; }

runtime_id() {
    case "$(uname -m)" in
        x86_64) printf '%s\n' linux-x64 ;;
        aarch64) printf '%s\n' linux-arm64 ;;
        *) die 'Only x64 and ARM64 are supported.' ;;
    esac
}

begin_stage() {
    CURRENT_STAGE=$1
    completed=$(wc -l < "$PROGRESS")
    case "$ACTION" in install) total=4 ;; remote) total=4 ;; *) total=8 ;; esac
    percent=$((completed * 95 / total));[ "$percent" -le 95 ] || percent=95
    printf '%s\n%s\n' "$percent" "$CURRENT_STAGE" > "$STATE.tmp"
    mv -f "$STATE.tmp" "$STATE"
    printf '\n--- %s ---\n' "$CURRENT_STAGE"
}

step() {
    begin_stage "$1"
    shift
    "$@"
    printf '✓ %s\n' "$CURRENT_STAGE" >> "$PROGRESS"
}

clear_update_maintenance() {
    if "$BIN" node maintenance done; then
        MAINT_PENDING=0
        printf '✓ Статус update снят\n' >> "$PROGRESS"
    else
        printf '%s\n' 'PNT: не удалось снять статус update.' >&2
    fi
}

debian_target() {
    . /etc/os-release
    case "$ID:$VERSION_ID" in debian:12|debian:13) ;; *) return 1 ;; esac
    printf '%s-debian%s\n' "$(runtime_id)" "$VERSION_ID"
}

runtime_packages() {
    require_command apt-get
    [ -r /etc/os-release ] || die 'Cannot read /etc/os-release.'
    . /etc/os-release
    [ "$ID" = debian ] || die 'Automatic installation supports Debian only.'
    case "$VERSION_ID" in
        12) icu_package=libicu72; ssl_package=libssl3 ;;
        13) icu_package=libicu76; ssl_package=libssl3t64 ;;
        *) die 'Debian 12 or 13 is required.' ;;
    esac
    RUNTIME_PACKAGES="ca-certificates curl openssh-client systemd nftables iptables iproute2 util-linux bsdutils python3 libc6 libgcc-s1 libgssapi-krb5-2 libstdc++6 tzdata zlib1g fuse3 kmod $icu_package $ssl_package libmsquic"
}

apt_install() { apt-get -o "Dir::Cache::archives=$TEMP_DIR/apt/" "$@"; }

configure_microsoft_packages() {
    if dpkg-query -W -f='${Status}' packages-microsoft-prod 2>/dev/null | grep -q 'install ok installed'; then
        return 0
    fi
    curl -fsSL "https://packages.microsoft.com/config/debian/$VERSION_ID/packages-microsoft-prod.deb" -o "$1"
    dpkg -i "$1"
    apt-get update
}

download_kit_dependencies() {
    require_root
    runtime_packages
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y --no-install-recommends ca-certificates curl
    configure_microsoft_packages "$1/packages-microsoft-prod.deb"
    install -d -m 755 "$1/apt/partial"
    : > "$1/empty-status"
    apt-get -o "Dir::State::status=$1/empty-status" -o "Dir::Cache::archives=$1/apt/" \
        --download-only --no-install-recommends install -y $RUNTIME_PACKAGES
    : > "$1/apt/complete"
}

install_dependencies() {
    runtime_packages
    if runtime_installed; then
        [ "${1:-}" != runtime ] || return 0
        if command -v git >/dev/null 2>&1 && command -v dotnet >/dev/null 2>&1 &&
            command -v cc >/dev/null 2>&1 && command -v pkg-config >/dev/null 2>&1 && pkg-config --exists fuse3 &&
            dotnet --list-sdks 2>/dev/null | grep -q '^10\.'; then return 0; fi
    fi
    export DEBIAN_FRONTEND=noninteractive
    install -d -m 755 "$TEMP_DIR/apt" "$TEMP_DIR/apt/partial"
    apt-get update
    apt_install install -y ${RUNTIME_PACKAGES% libmsquic}
    configure_microsoft_packages "$TEMP_DIR/packages-microsoft-prod.deb"
    apt_install install -y libmsquic
    [ "${1:-}" != runtime ] || return 0
    apt_install install -y git gcc libc6-dev pkg-config libfuse3-dev
    if ! command -v dotnet >/dev/null 2>&1 || ! dotnet --list-sdks 2>/dev/null | grep -q '^10\.'; then
        apt_install install -y dotnet-sdk-10.0
    fi
    dotnet --list-sdks | grep -q '^10\.' || die '.NET 10 SDK installation failed.'
}

runtime_installed() {
    for package in $RUNTIME_PACKAGES; do
        [ "$(dpkg-query -W -f='${Status}' "$package" 2>/dev/null || true)" = 'install ok installed' ] || return 1
    done
}

prepare_cached_runtime() {
    runtime_packages
    runtime_installed && return 0
    if [ -d "$KIT_DIR/apt" ]; then
        set --
        for archive in "$KIT_DIR"/apt/*.deb; do
            [ -f "$archive" ] || continue
            package=$(dpkg-deb -f "$archive" Package)
            version=$(dpkg-deb -f "$archive" Version)
            installed=$(dpkg-query -W -f='${Version}' "$package" 2>/dev/null || true)
            if [ -z "$installed" ] || dpkg --compare-versions "$installed" lt "$version"; then set -- "$@" "$archive"; fi
        done
        # APT must be able to stage local .deb files even when repository access is disabled.
        if [ "$#" -gt 0 ] && DEBIAN_FRONTEND=noninteractive apt-get \
            -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts=- \
            --no-install-recommends --no-remove install -y "$@" &&
            runtime_installed; then return 0; fi
    fi
    if [ "$COLD" -eq 1 ] || [ "${PNT_COORDINATED_UPDATE:-0}" = 1 ]; then
        die 'The update kit cannot install all runtime dependencies offline.'
    fi
    install_dependencies runtime
}

stage_kit() {
    KIT_DIR=$TEMP_DIR/kit
    install -d -m 700 "$KIT_DIR" "$TEMP_DIR/build"
    runtime_packages
    if runtime_installed; then
        tar --no-same-owner --no-same-permissions -xzf "$1" -C "$KIT_DIR" pnt pnt.sh deploy/pnt.service deploy/operation-ui.sh revision
        if tar -tzf "$1" | grep -Fxq web.zip; then
            tar --no-same-owner --no-same-permissions -xzf "$1" -C "$KIT_DIR" web.zip
        fi
    else
        tar --no-same-owner --no-same-permissions -xzf "$1" -C "$KIT_DIR"
    fi
    [ -s "$KIT_DIR/pnt" ] && [ -f "$KIT_DIR/deploy/pnt.service" ] && [ -f "$KIT_DIR/pnt.sh" ] &&
        [ -f "$KIT_DIR/deploy/operation-ui.sh" ] || die 'Incomplete Linux release kit.'
    RELEASE_COMMIT=$(cat "$KIT_DIR/revision")
    printf '%s\n' "$RELEASE_COMMIT" | grep -Eq '^[a-fA-F0-9]{40}$' || die 'Invalid release revision.'
    install -m 755 "$KIT_DIR/pnt" "$TEMP_DIR/build/pnt"
    BUILD_UNIT=$KIT_DIR/deploy/pnt.service
}

publish_web_assets() {
    if [ -n "$KIT_DIR" ]; then
        [ -f "$KIT_DIR/web.zip" ] || return 0
        set -- web-publish installed "$KIT_DIR/web.zip"
    else
        [ -f "$SCRIPT_DIR/web/index.html" ] || return 0
        set -- web-publish-directory installed "$SCRIPT_DIR/web"
    fi
    "$BIN" cache "$@" || printf '%s\n' 'PNT: не удалось опубликовать веб-панель в Storage.'
}

publish_release() {
    if [ -z "$RELEASE_COMMIT" ]; then
        RELEASE_COMMIT=$(as_invoker git -C "$SCRIPT_DIR" rev-parse HEAD 2>/dev/null) || return 0
    fi
    apt_packages=$TEMP_DIR/apt
    if [ -n "$KIT_DIR" ]; then
        if [ -d "$KIT_DIR/apt" ]; then apt_packages=$KIT_DIR/apt; fi
    else
        runtime_packages
        if [ -f "$TEMP_DIR/previous.tar.gz" ]; then
            # The signed previous kit has already been checked before sharing its Debian archives.
            if tar -tzf "$TEMP_DIR/previous.tar.gz" | grep -qx 'apt/complete'; then
                install -d -m 755 "$TEMP_DIR/previous"
                tar -xzf "$TEMP_DIR/previous.tar.gz" -C "$TEMP_DIR/previous"
                apt_packages=$TEMP_DIR/previous/apt
            fi
        fi
        if [ "$apt_packages" = "$TEMP_DIR/apt" ]; then
            install -d -m 755 "$apt_packages" "$apt_packages/partial"
            : > "$TEMP_DIR/empty-status"
            if DEBIAN_FRONTEND=noninteractive timeout 120 apt-get -o "Dir::State::status=$TEMP_DIR/empty-status" \
                -o "Dir::Cache::archives=$apt_packages/" --download-only --no-install-recommends install -y $RUNTIME_PACKAGES; then
                : > "$apt_packages/complete"
            else
                printf '%s\n' 'PNT: комплект Debian содержит только пакеты, доступные в локальном кэше.'
            fi
        fi
    fi
    "$BIN" cache release-publish "$RELEASE_COMMIT" "$(debian_target)" "$BIN" "$SCRIPT_DIR" "$apt_packages" ||
        printf '%s\n' 'PNT: не удалось разместить комплект релиза в кэше.'
}

publish_source() {
    [ -f "$SCRIPT_DIR/pnt.csproj" ] || die 'pnt.csproj is missing.'
    as_invoker mkdir -p "$TEMP_DIR/build"
    fuse_bridge=$TEMP_DIR/build/pnt-storage-fuse.so
    as_invoker cc -std=gnu11 -O2 -fPIC -shared -Wall -Wextra -Werror "$SCRIPT_DIR/storage-native/fuse.c" -o "$fuse_bridge" -lfuse3
    source_revision=${1:-}
    set -- "$SCRIPT_DIR/pnt.csproj" -c Release -r "$(runtime_id)" --self-contained true \
        -p:PublishSingleFile=true -p:PntFuseBridge="$fuse_bridge" -o "$TEMP_DIR/build"
    if [ -n "$source_revision" ]; then set -- "$@" "-p:SourceRevisionId=$source_revision"; fi
    as_invoker dotnet publish "$@"
    [ -s "$TEMP_DIR/build/pnt" ] || die 'Build did not produce pnt.'
}

save_source_dir() {
    if [ -n "$KIT_DIR" ]; then
        SCRIPT_DIR=$INSTALL_DIR/deployment
        install -d -m 755 "$SCRIPT_DIR/deploy"
        install -m 755 "$KIT_DIR/pnt.sh" "$SCRIPT_DIR/pnt.sh"
        install -m 644 "$KIT_DIR/deploy/pnt.service" "$KIT_DIR/deploy/operation-ui.sh" "$SCRIPT_DIR/deploy/"
    fi
    install -d -m 700 /etc/pnt
    printf '%s\n' "$SCRIPT_DIR" > "$SOURCE_FILE"
    printf '%s\n' "$(invoker)" > "$INVOKER_FILE"
    chmod 600 "$SOURCE_FILE" "$INVOKER_FILE"
}

configure_access() {
    "$BIN" _prepare-access
    chown root:pnt "$BIN"
    chmod 750 "$BIN"
}

prepare_kernel_devices() {
    [ -c /dev/fuse ] || modprobe fuse 2>/dev/null || true
    [ -c /dev/net/tun ] || modprobe tun 2>/dev/null || true
    if [ ! -c /dev/fuse ]; then
        printf '%s\n' 'PNT: /dev/fuse недоступен. В контейнере устройство должно быть предоставлено хостом.'
    fi
    if [ ! -c /dev/net/tun ]; then
        printf '%s\n' 'PNT: /dev/net/tun недоступен. В контейнере устройство должно быть предоставлено хостом.'
    fi
}

install_local() {
    [ ! -e "$BIN" ] || die 'PNT is already installed; use update.'
    if [ -n "$PACKAGE_FILE" ]; then
        step 'Комплект PNT распакован' stage_kit "$PACKAGE_FILE"
        step 'Зависимости Debian подготовлены' prepare_cached_runtime
    else
        step 'Зависимости Debian и .NET установлены' install_dependencies
        if [ "$(invoker)" != root ]; then chown "$(invoker)" "$TEMP_DIR"; fi
        step 'Бинарник собран' publish_source
    fi
    prepare_kernel_devices
    install -d -m 755 "$INSTALL_DIR"
    install -d -m 700 /var/lib/pnt
    begin_stage 'Установка бинарника и службы'
    INSTALLED=1
    install -m 755 "$TEMP_DIR/build/pnt" "$BIN"
    ln -sfn "$BIN" "$LINK"
    install -m 644 "$BUILD_UNIT" "$UNIT"
    save_source_dir
    step 'Группа pnt и права доступа настроены' configure_access
    systemctl daemon-reload
    systemctl enable --now pnt.service
    sleep 2
    systemctl is-active --quiet pnt.service || die 'Service did not start.'
    publish_web_assets
    publish_release
    printf '✓ Служба установлена и запущена\n' >> "$PROGRESS"
}

refresh_update_sources() {
    [ -f "$BIN" ] || die 'PNT is not installed.'
    [ -f "$UNIT" ] || die 'pnt.service is missing.'
    if ! command -v git >/dev/null 2>&1; then
        apt-get update
        DEBIAN_FRONTEND=noninteractive apt-get install -y git ca-certificates
    fi
    if [ ! -e "$SCRIPT_DIR/.git" ]; then
        SCRIPT_DIR=$INSTALL_DIR/source
        if [ ! -e "$SCRIPT_DIR/.git" ]; then
            install -d -m 755 -o "$(invoker)" "$SCRIPT_DIR"
            as_invoker git clone "$REPOSITORY" "$SCRIPT_DIR"
        fi
    fi
    checkout=$(as_invoker git -C "$SCRIPT_DIR" rev-parse --show-toplevel) || die 'Git checkout is required.'
    [ "$checkout" = "$SCRIPT_DIR" ] || die 'Run pnt.sh from the checkout root.'
    branch=$(as_invoker git -C "$SCRIPT_DIR" symbolic-ref --quiet --short HEAD) || die 'A Git branch is required.'
    as_invoker git -C "$SCRIPT_DIR" remote set-url origin "$REPOSITORY"
    expected=''
    if [ -n "$EVENT_ID" ]; then expected=$("$BIN" cache release-version "$EVENT_ID" 2>/dev/null || true); fi
    if printf '%s\n' "$expected" | grep -Eq '^[a-fA-F0-9]{40}$'; then
        as_invoker git -C "$SCRIPT_DIR" cat-file -e "$expected^{commit}" 2>/dev/null ||
            as_invoker git -C "$SCRIPT_DIR" fetch origin "$expected"
        as_invoker git -C "$SCRIPT_DIR" merge --ff-only "$expected"
        [ "$(as_invoker git -C "$SCRIPT_DIR" rev-parse HEAD)" = "$expected" ] || die 'Source revision differs from the update announcement.'
    else
        as_invoker git -C "$SCRIPT_DIR" pull --ff-only origin "$branch"
    fi
}

cold_checkout_revision() (
    require_command git
    checkout=$(as_invoker git -C "$SCRIPT_DIR" rev-parse --show-toplevel) || die 'Run the cold update from a Git checkout.'
    [ "$checkout" = "$SCRIPT_DIR" ] || die 'Run pnt.sh from the checkout root.'
    changes=$(as_invoker git -C "$SCRIPT_DIR" status --porcelain) || die 'Could not verify the Git checkout.'
    [ -z "$changes" ] || die 'The cold update requires a clean Git checkout.'
    revision=$(as_invoker git -C "$SCRIPT_DIR" rev-parse --verify HEAD) || die 'The checkout has no commit.'
    printf '%s\n' "$revision" | grep -Eq '^[a-f0-9]{40}$' || die 'The cold update requires a full Git SHA.'
    printf '%s\n' "$revision"
)

require_cold_stopped() {
    [ "$(systemctl show -p LoadState --value pnt.service)" = loaded ] &&
        [ "$(systemctl show -p ActiveState --value pnt.service)" = inactive ] ||
        die 'Stop the installed pnt.service before the cold update.'
}

prepare_cold_source() {
    require_cold_stopped
    [ -x "$BIN" ] && [ -f "$UNIT" ] || die 'The existing PNT binary and unit are required for rollback.'
    [ "$(cold_checkout_revision)" = "$RELEASE_COMMIT" ] || die 'The cold update checkout changed before preparation.'
    step 'Зависимости Debian и QUIC установлены' install_dependencies
    if [ "$(invoker)" != root ]; then chown "$(invoker)" "$TEMP_DIR"; fi
    snapshot=$TEMP_DIR/source.tar
    archive_source=$SCRIPT_DIR
    if [ -z "$COLD_CONFIG" ]; then
        COLD_SOURCE_REPOSITORY=$TEMP_DIR/cold-source.git
        as_invoker git init --quiet --bare --template= --object-format=sha1 "$COLD_SOURCE_REPOSITORY"
        as_invoker git --no-replace-objects -C "$COLD_SOURCE_REPOSITORY" -c protocol.file.allow=always \
            -c fetch.unpackLimit=1 -c fetch.fsckObjects=true fetch --depth=1 --no-tags -- \
            "$SCRIPT_DIR" "$RELEASE_COMMIT:refs/heads/pnt-cold"
        saved_revision=$(as_invoker git --no-replace-objects -C "$COLD_SOURCE_REPOSITORY" rev-parse --verify 'refs/heads/pnt-cold^{commit}')
        [ "$saved_revision" = "$RELEASE_COMMIT" ] || die 'The staged Git snapshot does not match the cold update SHA.'
        archive_source=$COLD_SOURCE_REPOSITORY
    fi
    as_invoker git --no-replace-objects -C "$archive_source" archive --format=tar --output="$snapshot" "$RELEASE_COMMIT"
    SCRIPT_DIR=$TEMP_DIR/source
    as_invoker mkdir -m 700 "$SCRIPT_DIR"
    as_invoker tar --no-same-owner --no-same-permissions -xf "$snapshot" -C "$SCRIPT_DIR"
    BUILD_UNIT=$SCRIPT_DIR/deploy/pnt.service
    step 'Бинарник согласованной ревизии собран' publish_source "$RELEASE_COMMIT"
}

prepare_cold_package() {
    require_cold_stopped
    [ -x "$BIN" ] && [ -f "$UNIT" ] || die 'The existing PNT binary and unit are required for rollback.'
    package_copy=$TEMP_DIR/release.tar.gz
    cp -- "$PACKAGE_FILE" "$package_copy"
    digest=$(sha256sum < "$package_copy" | cut -d ' ' -f1)
    [ "$digest" = "$COLD_DIGEST" ] || die 'The cold update package SHA-256 does not match.'
    step 'Проверен полный комплект холодного обновления' "$BIN" _release-kit verify-complete \
        "$package_copy" "$(debian_target)" "$RELEASE_COMMIT"
    step 'Комплект холодного обновления распакован' stage_kit "$package_copy"
}

prepare_cold_bootstrap() {
    require_cold_stopped
    begin_stage 'Подготовка полномочий координатора'
    COLD_BOOTSTRAP=pending
    if [ -n "$COLD_CONFIG" ]; then
        bootstrap_result=$("$BIN" _coordinator-bootstrap import "$RELEASE_COMMIT" "$COLD_CONFIG")
    else
        set -- "$RELEASE_COMMIT" --source "$COLD_SOURCE_REPOSITORY"
        if [ -n "$COLD_RETIRE_WAVE" ]; then set -- "$@" --retire-wave "$COLD_RETIRE_WAVE"; fi
        bootstrap_result=$("$BIN" _coordinator-bootstrap "$@")
    fi
    case "$bootstrap_result" in
        prepared|existing) COLD_BOOTSTRAP=$bootstrap_result ;;
        *) die 'Unexpected result while preparing the coordinator assignment.' ;;
    esac
    printf '✓ Полномочия координатора подготовлены\n' >> "$PROGRESS"
}

update_local() {
    if [ -n "$KIT_DIR" ]; then
        step 'Зависимости Debian подготовлены' prepare_cached_runtime
    elif [ "$COLD" -eq 1 ]; then
        prepare_cold_source
    else
        "$BIN" cache release-get installed "$(debian_target)" "$TEMP_DIR/previous.tar.gz" >/dev/null 2>&1 || true
        step 'Зависимости Debian и QUIC установлены' install_dependencies
        if [ "$(invoker)" != root ]; then chown "$(invoker)" "$TEMP_DIR"; fi
        step 'Бинарник собран' publish_source
    fi
    if [ "$COLD" -eq 1 ]; then
        version=$("$TEMP_DIR/build/pnt" --version)
        case "$version" in
            *+"$RELEASE_COMMIT") ;;
            *) die 'The PNT executable does not match the cold update SHA.' ;;
        esac
    fi
    prepare_kernel_devices
    if [ "$COLD" -eq 1 ]; then
        COLD_RECOVERY=$(mktemp -d "$INSTALL_DIR/.cold-update.XXXXXX")
        BACKUP_BIN=$COLD_RECOVERY/pnt
        BACKUP_UNIT=$COLD_RECOVERY/pnt.service
    else
        BACKUP_BIN=$(mktemp "$INSTALL_DIR/.pnt-old.XXXXXX")
        BACKUP_UNIT=$TEMP_DIR/pnt.service.old
    fi
    running=$(systemctl show -p MainPID --value pnt.service)
    case "$running" in ''|0|*[!0-9]*) running='' ;; esac
    if [ -f "$BIN" ]; then
        cp -p "$BIN" "$BACKUP_BIN"
    elif [ -n "$running" ] && [ "$(readlink "/proc/$running/exe" || true)" = "$BIN (deleted)" ]; then
        install -m 755 "/proc/$running/exe" "$BACKUP_BIN"
    else
        die 'The previous PNT binary could not be backed up.'
    fi
    cp -p "$UNIT" "$BACKUP_UNIT"
    if [ "$COLD" -eq 1 ]; then
        require_cold_stopped
    else
        if systemctl is-active --quiet pnt.service; then OLD_ACTIVE=1; fi
        if "$BIN" node status --require-cluster >/dev/null 2>&1; then
            MAINT_PENDING=1
            if "$BIN" node maintenance start; then
                printf '✓ Статус update разослан узлам кластера\n' >> "$PROGRESS"
                sleep 8
            else
                printf '%s\n' 'PNT: не удалось подтвердить установку статуса update.'
            fi
        fi
        begin_stage 'Остановка службы'
        systemctl stop pnt.service
        STOPPED=1
        printf '✓ Служба остановлена\n' >> "$PROGRESS"
    fi
    [ -s "$TEMP_DIR/build/pnt" ] || die 'Build did not produce pnt.'
    STAGED_BIN=$(mktemp "$INSTALL_DIR/.pnt-new.XXXXXX")
    install -m 755 "$TEMP_DIR/build/pnt" "$STAGED_BIN"
    mv -f "$STAGED_BIN" "$BIN"
    STAGED_BIN=''
    SWAPPED=1
    install -m 644 "$BUILD_UNIT" "$UNIT"
    if [ -z "$KIT_DIR" ] && [ "$COLD" -eq 0 ]; then save_source_dir; fi
    step 'Группа pnt и права доступа настроены' configure_access
    if [ "$COLD" -eq 1 ]; then prepare_cold_bootstrap; fi
    if [ "$LOCAL_ONLY" -eq 1 ]; then
        override=$(mktemp /etc/pnt/.local-update.XXXXXX)
        printf '%s\n%s\n' "$RELEASE_COMMIT" "$(date +%s%3N)" > "$override"
        mv -f "$override" /etc/pnt/local-update
    fi
    begin_stage 'Запуск обновлённой службы'
    systemctl daemon-reload
    if [ "$COLD" -eq 1 ]; then
        require_cold_stopped
        COLD_START_ATTEMPTED=1
    fi
    systemctl start pnt.service
    sleep 2
    systemctl is-active --quiet pnt.service || die 'Updated service did not start.'
    if [ "$MAINT_PENDING" -eq 1 ]; then clear_update_maintenance; fi
    if [ "$COLD" -eq 1 ]; then
        step 'Полномочия и ревизия службы подтверждены' "$BIN" _coordinator-bootstrap verify "$RELEASE_COMMIT"
        if [ -z "$KIT_DIR" ]; then KIT_DIR=$SCRIPT_DIR; fi
        save_source_dir
        UPDATE_OK=1
        return
    fi
    if [ -n "$KIT_DIR" ]; then save_source_dir; fi
    printf '✓ Служба запущена с новой версией\n' >> "$PROGRESS"
    publish_web_assets
    [ -n "$KIT_DIR" ] || publish_release
    if [ -n "$EVENT_ID" ]; then
        step 'Обновление узла подтверждено' "$BIN" node update applied "$EVENT_ID"
    elif [ "$LOCAL_ONLY" -eq 0 ] && "$BIN" node status --require-cluster >/dev/null 2>&1; then
        if [ -z "$RELEASE_COMMIT" ]; then RELEASE_COMMIT=$(as_invoker git -C "$SCRIPT_DIR" rev-parse HEAD); fi
        step 'Обновление объявлено кластеру' "$BIN" node update announce "$RELEASE_COMMIT"
    fi
    UPDATE_OK=1
}

remote_ssh() { ssh -S "$SSH_SOCKET" -o BatchMode=yes "$REMOTE_HOST" "$@"; }

canonical_ipv4() {
    case "$1" in ''|*[!0123456789.]*) return 1 ;; esac
    octet='(0|[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-5])'
    printf '%s\n' "$1" | LC_ALL=C grep -Eq "^$octet(\.$octet){3}$"
}

remote_enrollment_target() {
    enrollment=$("$BIN" _node-provision enrollment) || die 'Не удалось определить режим вступления в PNT.'
    case "$enrollment" in
        legacy) enrollment_mode=legacy ;;
        'ready '*)
            endpoint=${enrollment#ready }
            coordinator_ip=${endpoint% *}
            coordinator_fingerprint=${endpoint##* }
            canonical_ipv4 "$coordinator_ip" || die 'Получен некорректный IPv4 координатора PNT.'
            case "$coordinator_fingerprint" in
                ''|*[!0123456789abcdefABCDEF]*) die 'Получен некорректный SHA-256 координатора PNT.' ;;
            esac
            [ "${#coordinator_fingerprint}" -eq 64 ] || die 'Получен неполный SHA-256 координатора PNT.'
            enrollment_mode=ready
            ;;
        *) die 'Получен неизвестный режим вступления в PNT.' ;;
    esac
}

remote_install_target() {
    identity=$(remote_ssh '. /etc/os-release; printf "%s:%s:%s\n" "$ID" "$VERSION_ID" "$(uname -m)"')
    case "$identity" in
        debian:12:x86_64) target=linux-x64-debian12 ;;
        debian:13:x86_64) target=linux-x64-debian13 ;;
        debian:12:aarch64) target=linux-arm64-debian12 ;;
        debian:13:aarch64) target=linux-arm64-debian13 ;;
        *) die "Неподдерживаемая платформа целевого сервера: $identity." ;;
    esac
}

build_remote_kit() (
    set -eu
    [ "$(debian_target)" = "$target" ] || exit 1
    install_dependencies || exit 1
    sources="$TEMP_DIR/initiator-source"
    install -d -m 755 -o "$(invoker)" "$sources"
    as_invoker git -C "$sources" init -q || exit 1
    as_invoker git -C "$sources" fetch --depth 1 "$REPOSITORY" "$revision" || exit 1
    as_invoker git -C "$sources" checkout -q --detach FETCH_HEAD || exit 1
    [ "$(as_invoker git -C "$sources" rev-parse HEAD)" = "$revision" ] || exit 1
    SCRIPT_DIR=$sources
    if [ "$(invoker)" != root ]; then chown "$(invoker)" "$TEMP_DIR"; fi
    publish_source "$revision" || exit 1
    dependencies=$TEMP_DIR/runtime-kit
    install -d -m 755 "$dependencies"
    download_kit_dependencies "$dependencies" || exit 1
    candidate=$TEMP_DIR/build/pnt
    as_invoker "$candidate" _release-kit pack "$archive" "$revision" "$target" "$candidate" "$sources" "$dependencies/apt" || exit 1
    "$BIN" _release-kit verify-complete "$archive" "$target" "$revision" || exit 1
    name="pnt-release-$revision-$target-offline"
    "$BIN" cache publish "$name" "$archive" || exit 1
    rm -f -- "$archive"
    "$BIN" cache fetch "$name" "$archive" || exit 1
)

prepare_remote_package() {
    remote_install_target
    archive=$TEMP_DIR/remote.tar.gz
    case "$PACKAGE_SOURCE" in
        --package)
            "$BIN" _release-kit verify "$PACKAGE_FILE" "$target"
            digest=$(sha256sum < "$PACKAGE_FILE" | cut -d ' ' -f1)
            name="pnt-install-$digest"
            "$BIN" cache publish "$name" "$PACKAGE_FILE"
            "$BIN" cache fetch "$name" "$archive"
            ;;
        --cached-package)
            "$BIN" cache fetch "$PACKAGE_FILE" "$archive"
            digest=$(sha256sum < "$archive" | cut -d ' ' -f1)
            [ "$digest" = "$PACKAGE_DIGEST" ] || die 'Контрольная сумма переданного вручную комплекта PNT не совпала.'
            ;;
        *)
            if revision=$("$BIN" cache release-get announced "$target" "$archive") &&
                "$BIN" _release-kit verify "$archive" "$target" "$revision"; then
                printf '%s\n' 'Комплект объявленной версии получен из PNT Storage.'
                return
            fi
            revision=$("$BIN" --version | sed -n 's/.*+\([a-f0-9]\{40\}\)$/\1/p')
            [ -n "$revision" ] || die 'Не удалось определить установленную версию PNT.'
            if "$BIN" cache release-get "$revision" "$target" "$archive" &&
                "$BIN" _release-kit verify-complete "$archive" "$target" "$revision"; then return; fi
            rm -f -- "$archive"
            if build_remote_kit; then return; fi
            rm -f -- "$archive"
            "$BIN" cache release-resolve "$revision" "$target" "$archive" ||
                die "Не удалось получить комплект $target. Укажите проверенный архив через --package."
            "$BIN" _release-kit verify-complete "$archive" "$target" "$revision"
            return
            ;;
    esac
    "$BIN" _release-kit verify "$archive" "$target"
}

send_remote_package() {
    digest=$(sha256sum < "$archive" | cut -d ' ' -f1)
    staging=$(remote_ssh 'umask 077; mktemp -d /var/tmp/pnt-package.XXXXXXXX')
    case "$staging" in *[!0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ/.-]*) die 'Недопустимый путь временного каталога на сервере.' ;; esac
    printf '%s\n' "$staging" | grep -Eq '^/var/tmp/pnt-package\.[a-zA-Z0-9]{8}$' || die 'Недопустимый путь временного каталога на сервере.'
    REMOTE_STAGE=$staging
    remote_ssh "umask 077; cat > '$staging/release.tar.gz'" < "$archive"
    remote_ssh "
        set -eu
        cd '$staging'
        printf '%s  release.tar.gz\n' '$digest' | sha256sum --check --status
        tar --no-same-owner --no-same-permissions -xzf release.tar.gz pnt.sh deploy/operation-ui.sh
        touch /etc/default/pnt
        sed -i '/^PNT_ADVERTISE_IP=/d' /etc/default/pnt
        printf '%s\n' 'PNT_ADVERTISE_IP=$remote_ip' >> /etc/default/pnt
        action=install
        if [ -x /usr/local/bin/pnt ]; then action=update; fi
        sh ./pnt.sh \"\$action\" --package '$staging/release.tar.gz'
    " </dev/null
}

install_remote() {
    REMOTE_HOST=$1
    SSH_SOCKET=$2
    remote_ip=${REMOTE_HOST#root@}
    canonical_ipv4 "$remote_ip" || die 'Invalid IPv4 address.'
    remote_enrollment_target
    initial_enrollment_mode=$enrollment_mode
    step 'Связь с удалённым сервером установлена' remote_ssh true
    if remote_ssh 'test -x /usr/local/bin/pnt && pnt node status --require-cluster >/dev/null 2>&1'; then
        die 'The remote server already belongs to a cluster.'
    fi
    begin_stage 'Подготовка комплекта и установка PNT на удалённом сервере'
    prepare_remote_package
    send_remote_package
    printf '✓ %s\n' "$CURRENT_STAGE" >> "$PROGRESS"
    remote_enrollment_target
    if [ "$enrollment_mode" = ready ]; then
        step 'Настроена заявка на подписанное вступление в PNT' \
            remote_ssh "pnt node join $coordinator_ip --fingerprint $coordinator_fingerprint" </dev/null
        printf '%s\n' "На координаторе ($coordinator_ip) выполните pnt node requests и подтвердите заявку: pnt node accept <ID> --fingerprint <SHA-256>." \
            'Используйте ID и отпечаток, показанные выше. Установленный узел ожидает подтверждения.'
        return
    fi
    [ "$initial_enrollment_mode" = legacy ] || die 'Подписанная конфигурация координатора PNT стала недоступна.'
    begin_stage 'Параметры подключения переданы через SSH'
    # Keep the cluster credential off command lines, disk and operation logs.
    remote_identity=$(remote_ssh 'pnt _node-provision identity')
    connection_bundle=$(printf '%s\n' "$remote_identity" | "$BIN" _node-provision export)
    printf '%s\n' "$connection_bundle" | remote_ssh 'pnt _node-provision import'
    unset connection_bundle remote_identity
    printf '✓ %s\n' "$CURRENT_STAGE" >> "$PROGRESS"
    begin_stage 'Новый узел подключён к кластеру'
    remote_ssh 'pnt node status --require-cluster >/dev/null'
    printf '✓ %s\n' "$CURRENT_STAGE" >> "$PROGRESS"
}

restore_cold_update() {
    [ "$SWAPPED" -eq 1 ] || return 0
    if [ "$COLD_START_ATTEMPTED" -eq 1 ] ||
        [ "$(systemctl show -p ActiveState --value pnt.service)" != inactive ]; then
        COLD_PRESERVE=1
        systemctl stop pnt.service || printf '%s\n' 'PNT: не удалось подтвердить остановку службы после ошибки обновления.'
    elif [ "$COLD_BOOTSTRAP" = pending ] ||
        { [ "$COLD_BOOTSTRAP" = prepared ] && ! "$BIN" _coordinator-bootstrap rollback "$RELEASE_COMMIT"; }; then
        COLD_PRESERVE=1
    else
        # Keep the original backup until both the binary and the unit have been restored.
        STAGED_BIN=$(mktemp "$INSTALL_DIR/.pnt-restore.XXXXXX")
        if [ -n "$STAGED_BIN" ] && cp -p "$BACKUP_BIN" "$STAGED_BIN" &&
            mv -f "$STAGED_BIN" "$BIN" && install -m 644 "$BACKUP_UNIT" "$UNIT" && systemctl daemon-reload; then
            STAGED_BIN=''
        else
            COLD_PRESERVE=1
        fi
    fi
    if [ "$COLD_PRESERVE" -eq 1 ]; then
        printf 'PNT: резервные бинарник и unit сохранены в %s. Проверьте состояние миграции перед запуском службы.\n' "$COLD_RECOVERY"
    fi
}

finish_worker() {
    code=$?
    trap - EXIT HUP INT TERM
    set +e
    if [ "$code" -ne 0 ]; then
        if [ "$ACTION" = install ] && [ "$INSTALLED" -eq 1 ]; then
            systemctl disable --now pnt.service >/dev/null 2>&1
            rm -f "$LINK" "$BIN" "$UNIT"
            systemctl daemon-reload
        fi
        if [ "$COLD" -eq 1 ] && [ "$UPDATE_OK" -eq 0 ]; then
            restore_cold_update
        elif [ "$ACTION" = update ] && [ "$UPDATE_OK" -eq 0 ]; then
            if [ "$SWAPPED" -eq 1 ]; then
                systemctl stop pnt.service
                mv -f "$BACKUP_BIN" "$BIN"
                BACKUP_BIN=''
                install -m 644 "$BACKUP_UNIT" "$UNIT"
                systemctl daemon-reload
            fi
            if [ "$STOPPED" -eq 1 ] && [ "$OLD_ACTIVE" -eq 1 ]; then systemctl start pnt.service; fi
            if [ "$MAINT_PENDING" -eq 1 ] && systemctl is-active --quiet pnt.service; then clear_update_maintenance; fi
        fi
        printf '✗ %s\n' "${CURRENT_STAGE:-Операция завершилась ошибкой}" >> "$PROGRESS"
    fi
    if [ -n "$SSH_SOCKET" ] && [ -n "$REMOTE_HOST" ]; then
        if [ -n "$REMOTE_STAGE" ]; then remote_ssh "rm -rf -- '$REMOTE_STAGE'" </dev/null; fi
        ssh -S "$SSH_SOCKET" -O exit "$REMOTE_HOST" >/dev/null 2>&1
    fi
    [ -z "$STAGED_BIN" ] || rm -f "$STAGED_BIN"
    if [ "$COLD_PRESERVE" -eq 0 ]; then
        [ -z "$BACKUP_BIN" ] || rm -f "$BACKUP_BIN"
        if [ -n "$COLD_RECOVERY" ]; then
            rm -f "$COLD_RECOVERY/pnt.service"
            rmdir "$COLD_RECOVERY"
        fi
    fi
    [ -z "$TEMP_DIR" ] || rm -rf "$TEMP_DIR"
    if [ "$code" -eq 0 ]; then printf '100\nГотово\n' > "$STATE.tmp";mv -f "$STATE.tmp" "$STATE";fi
    printf '%s\n' "$code" > "$RESULT"
    exit "$code"
}

worker() {
    require_root
    ACTION=$1
    OP_ID=$2
    EVENT_ID=${3:-}
    LOCAL_ONLY=0
    COLD=0
    COLD_REVISION=''
    COLD_CONFIG=''
    COLD_DIGEST=''
    COLD_RETIRE_WAVE=''
    PACKAGE_FILE=''
    if [ "$ACTION" = install ]; then PACKAGE_FILE=$EVENT_ID; EVENT_ID=''; fi
    CURRENT_WORKER=${4:-}
    if [ "$ACTION" = update ] && [ "$EVENT_ID" = --package ]; then
        PACKAGE_FILE=$4; EVENT_ID=''; CURRENT_WORKER=''
        if [ "${5:-}" = --local-only ]; then LOCAL_ONLY=1; fi
    fi
    if [ "${PNT_COORDINATED_UPDATE:-0}" = 1 ]; then
        [ "$ACTION" = update ] && [ "$LOCAL_ONLY" -eq 1 ] && [ -n "$PACKAGE_FILE" ] ||
            die 'The coordinated update requires a staged package.'
    fi
    if [ "$ACTION" = update ] && [ "$EVENT_ID" = --cold ]; then
        COLD=1; COLD_REVISION=${4:-}; COLD_CONFIG=${5:-}
        PACKAGE_FILE=${6:-}; COLD_DIGEST=${7:-}; COLD_RETIRE_WAVE=${8:-}
        printf '%s\n' "$COLD_REVISION" | grep -Eq '^[a-f0-9]{40}$' || die 'Invalid cold update SHA.'
        if [ -n "$COLD_RETIRE_WAVE" ]; then
            [ -z "$COLD_CONFIG" ] && [ -z "$PACKAGE_FILE" ] || die 'Only the first coordinator may retire a legacy wave.'
            require_wave_revision "$COLD_RETIRE_WAVE"
            [ "$COLD_RETIRE_WAVE" != "$COLD_REVISION" ] || die 'The legacy wave must differ from the cold update revision.'
        fi
        if [ -n "$COLD_CONFIG" ]; then
            case "$COLD_CONFIG" in /*) ;; *) die 'The coordinator configuration must use an absolute path.' ;; esac
            [ -f "$COLD_CONFIG" ] || die 'The coordinator configuration file is unavailable.'
        fi
        if [ -n "$PACKAGE_FILE" ]; then
            [ -n "$COLD_CONFIG" ] && [ -f "$PACKAGE_FILE" ] || die 'The cold follower update requires a package and configuration.'
            printf '%s\n' "$COLD_DIGEST" | grep -Eq '^[a-f0-9]{64}$' || die 'Invalid cold update package SHA-256.'
        fi
        EVENT_ID=''; CURRENT_WORKER=''
    fi
    SSH_SOCKET=''
    REMOTE_HOST=''
    REMOTE_STAGE=''
    PACKAGE_SOURCE=''
    if [ "$ACTION" = remote ]; then
        REMOTE_HOST=$3; SSH_SOCKET=$4; EVENT_ID=''; CURRENT_WORKER=''
        PACKAGE_SOURCE=${5:-}
        PACKAGE_FILE=${6:-}
        PACKAGE_DIGEST=${PACKAGE_FILE#pnt-install-}
    fi
    case "$OP_ID" in *[!a-zA-Z0-9-]*|'') die 'Invalid operation ID.' ;; esac
    install -d -m 700 "$OPERATIONS"
    PROGRESS=$OPERATIONS/$OP_ID.progress
    RESULT=$OPERATIONS/$OP_ID.result
    LOG=$OPERATIONS/$OP_ID.log
    STATE=$OPERATIONS/$OP_ID.stage
    if [ "$CURRENT_WORKER" != current ]; then rm -f "$RESULT"; : > "$PROGRESS"; fi
    exec >> "$LOG" 2>&1
    TEMP_DIR=''
    STAGED_BIN=''
    BACKUP_BIN=''
    BACKUP_UNIT=''
    SWAPPED=0
    STOPPED=0
    OLD_ACTIVE=0
    UPDATE_OK=0
    MAINT_PENDING=0
    INSTALLED=0
    KIT_DIR=''
    RELEASE_COMMIT=$COLD_REVISION
    COLD_BOOTSTRAP=unprepared
    COLD_SOURCE_REPOSITORY=''
    COLD_START_ATTEMPTED=0
    COLD_PRESERVE=0
    COLD_RECOVERY=''
    BUILD_UNIT=$SCRIPT_DIR/deploy/pnt.service
    begin_stage 'Подготовка'
    trap finish_worker EXIT
    trap 'exit 1' HUP INT TERM
    require_command flock
    if [ "$CURRENT_WORKER" = current ]; then
        [ "$ACTION" = update ] && [ "${PNT_UPDATE_HANDOFF:-}" = "$OP_ID" ] || die 'Invalid update handoff.'
        unset PNT_UPDATE_HANDOFF
    else
        exec 9>/run/pnt-maintenance.lock
    fi
    flock -n 9 || die 'Another PNT installation or update is already running.'
    TEMP_DIR=$(mktemp -d)
    if [ "$COLD" -eq 1 ]; then
        if [ -n "$PACKAGE_FILE" ]; then prepare_cold_package; fi
        update_local
        return
    fi
    if [ "$ACTION" = update ] && [ -n "$PACKAGE_FILE" ]; then
        if [ "$LOCAL_ONLY" -eq 1 ]; then
            verifier=$BIN
            if [ ! -x "$verifier" ]; then
                verifier_pid=$(systemctl show -p MainPID --value pnt.service)
                case "$verifier_pid" in ''|0|*[!0-9]*) die 'A running PNT verifier is required.' ;; esac
                verifier=/proc/$verifier_pid/exe
                [ "$(readlink "$verifier" || true)" = "$BIN (deleted)" ] || die 'Unexpected running PNT binary.'
            fi
            step 'Проверен комплект для локального обновления' "$verifier" _release-kit verify "$PACKAGE_FILE" "$(debian_target)"
        fi
        step 'Комплект обновления распакован' stage_kit "$PACKAGE_FILE"
        update_local
        return
    fi
    if [ "$ACTION" = update ] && [ "$CURRENT_WORKER" != current ]; then
        set -- announced "$(debian_target)" "$TEMP_DIR/release.tar.gz"
        if [ -n "$EVENT_ID" ]; then set -- "$@" "$EVENT_ID"; fi
        if "$BIN" cache release-get "$@"; then
            step 'Комплект обновления получен из PNT' stage_kit "$TEMP_DIR/release.tar.gz"
            update_local
            return
        fi
        if [ -n "$EVENT_ID" ]; then
            die 'Комплект волны недоступен в PNT Storage. Работающая версия сохранена.'
        fi
        step 'Исходники обновлены из GitHub' refresh_update_sources
        rmdir "$TEMP_DIR"
        TEMP_DIR=''
        export PNT_UPDATE_HANDOFF="$OP_ID"
        exec /bin/sh "$SCRIPT_DIR/pnt.sh" _worker-current "$OP_ID" "$EVENT_ID"
    fi
    case "$ACTION" in
        install) install_local ;;
        update) update_local ;;
        remote) install_remote "$REMOTE_HOST" "$SSH_SOCKET" ;;
        *) die 'Unknown worker action.' ;;
    esac
}

watch_operation() {
    op_id=$1
    case "$2" in
        install) title='Установка PNT' ;;
        remote) title='Удалённая установка PNT' ;;
        update) title='Обновление PNT' ;;
    esac
    result_file=$OPERATIONS/$op_id.result
    log_file=$OPERATIONS/$op_id.log
    stage_file=$OPERATIONS/$op_id.stage
    . "$SCRIPT_DIR/deploy/operation-ui.sh"
    pnt_ui_start
    shown_bytes=0; last_stage=''; last_frame=''; stage='Подготовка'; percent=0
    while :; do
        # Read completion first so the final refresh includes all worker output.
        result=''
        if [ -s "$result_file" ]; then result=$(cat "$result_file"); fi
        bytes=0
        if [ -f "$log_file" ]; then
            bytes=$(wc -c < "$log_file")
        fi
        if [ -f "$stage_file" ]; then
            {
                IFS= read -r next_percent && IFS= read -r next_stage
            } < "$stage_file" && {
                case "$next_percent" in 100|[1-9][0-9]|[0-9]) percent=$next_percent ;; esac
                stage=$next_stage
            }
        fi
        if [ "$PNT_TUI" -eq 1 ]; then
            pnt_ui_size
            frame="$ui_rows:$ui_cols:$bytes:$percent:$stage"
            if [ "$frame" != "$last_frame" ]; then
                label=$(printf '%s' "$stage" | pnt_ui_plain | tr '\n' ' ')
                printf '%s' "$(pnt_ui_render "$title" "$percent" "$label" "$log_file")"
                last_frame=$frame
            fi
        else
            if [ "$stage" != "$last_stage" ]; then
                printf '\n--- %s ---\n' "$stage" | pnt_ui_plain
                last_stage=$stage
            fi
            if [ "$bytes" -gt "$shown_bytes" ]; then
                tail -c +"$((shown_bytes + 1))" -- "$log_file" | head -c "$((bytes - shown_bytes))" | pnt_ui_plain
            fi
        fi
        shown_bytes=$bytes
        if [ -n "$result" ]; then
            if [ "$PNT_TUI" -eq 1 ] && [ "$result" != 0 ]; then
                pnt_ui_stop
                pnt_ui_recent "$log_file" 8 >&2
            fi
            pnt_ui_stop
            printf 'PNT: результат %s. Журнал: %s\n' "$result" "$log_file"
            return "$result"
        fi
        if ! systemctl is-active --quiet "pnt-operation-$op_id"; then
            if [ -s "$result_file" ]; then continue; fi
            terminal=$PNT_TUI
            pnt_ui_stop
            if [ "$terminal" -eq 1 ]; then pnt_ui_recent "$log_file" 8 >&2; fi
            printf 'Фоновый процесс завершился без результата. Журнал: %s\n' "$log_file" >&2
            return 1
        fi
        sleep 0.2
    done
}

launch_operation() {
    require_root
    require_command systemd-run
    action=$1
    shift
    install -d -m 700 "$OPERATIONS"
    op_id=$(date +%s)-$$
    printf 'Запущена фоновая операция: %s\n' "$action"
    coordinated_option=''
    if [ "${PNT_COORDINATED_UPDATE:-0}" = 1 ]; then coordinated_option=--setenv=PNT_COORDINATED_UPDATE=1; fi
    if ! systemd-run --unit="pnt-operation-$op_id" --collect --property=Type=exec --setenv="PNT_INVOKER=$(invoker)" \
        ${coordinated_option:+"$coordinated_option"} \
        /bin/sh "$SCRIPT_DIR/pnt.sh" _worker "$action" "$op_id" "$@" >/dev/null; then
        if [ "$action" = remote ]; then ssh -S "$2" -O exit "$1" >/dev/null 2>&1 || true; fi
        die 'Could not launch background worker.'
    fi
    watch_operation "$op_id" "$action"
}

start_remote_install() {
    require_root
    require_command ssh
    host=$1
    shift
    case "$host" in root@*) ;; *) die 'Use root@IPv4.' ;; esac
    canonical_ipv4 "${host#root@}" || die 'Invalid IPv4 address.'
    "$BIN" node status --require-cluster >/dev/null || die 'Create or join a cluster on this server first.'
    install -d -m 700 /run/pnt
    socket=/run/pnt/ssh-$(date +%s)-$$.sock
    ssh -M -S "$socket" -o ControlPersist=3600 -fN "$host"
    launch_operation remote "$host" "$socket" "$@"
}

command_name=${1:-}
require_access
if [ "$#" -gt 0 ]; then shift; fi
case "$command_name" in
    install)
        case "$#" in
            0) launch_operation install ;;
            2) case "$1" in
                -r) start_remote_install "$2" ;;
                --package)
                    package=$(realpath -e -- "$2")
                    [ -f "$package" ] || die 'Укажите файл комплекта PNT.'
                    launch_operation install "$package"
                    ;;
                *) die 'Use install -r root@ip or install --package FILE.' ;;
               esac ;;
            4) [ "$1" = -r ] || die 'Use install -r root@ip --package FILE.'
               case "$3" in
                   --package)
                       package=$(realpath -e -- "$4")
                       [ -f "$package" ] || die 'Укажите файл комплекта PNT.'
                       start_remote_install "$2" "$3" "$package"
                       ;;
                   --cached-package)
                       printf '%s\n' "$4" | grep -Eq '^pnt-install-[a-f0-9]{64}$' || die 'Некорректное имя комплекта в кэше PNT.'
                       start_remote_install "$2" "$3" "$4" ;;
                   *) die 'Use install -r root@ip --package FILE.' ;;
               esac ;;
            *) die 'Use install, install -r root@ip [--package FILE] or install --package FILE.' ;;
        esac ;;
    update)
        if [ "$#" -eq 1 ] && [ "$1" = --check ]; then exec "$BIN" update --check; fi
        if [ "${1:-}" = --cold ]; then
            require_root
            require_cold_stopped
            if [ "$#" -eq 9 ] && [ "$2" = --coordinator-config ] && [ "$4" = --package ] &&
                [ "$6" = --revision ] && [ "$8" = --sha256 ]; then
                config=$(realpath -e -- "$3")
                package=$(realpath -e -- "$5")
                [ -f "$config" ] && [ -f "$package" ] || die 'Specify the coordinator configuration and release kit files.'
                launch_operation update --cold "$7" "$config" "$package" "$9"
                exit $?
            fi
            config=''
            inventory=''
            retire_wave=''
            shift
            if [ "${1:-}" = --retire-wave ]; then
                retire_wave=${2:-}
                require_wave_revision "$retire_wave"
                shift 2
            fi
            case "$#:${1:-}" in
                0:) ;;
                2:--coordinator-config)
                    [ -z "$retire_wave" ] || die 'Only the first coordinator may retire a legacy wave.'
                    config=$(realpath -e -- "$2")
                    [ -f "$config" ] || die 'Specify a coordinator configuration file.' ;;
                2:--cold-inventory)
                    inventory=$(realpath -e -- "$2")
                    [ -f "$inventory" ] && [ -r "$inventory" ] || die 'Specify a readable cold migration inventory file.' ;;
                *) die 'Use update --cold [--coordinator-config FILE | [--retire-wave SHA] [--cold-inventory FILE]].' ;;
            esac
            revision=$(cold_checkout_revision)
            if [ -n "$retire_wave" ]; then
                [ "$retire_wave" != "$revision" ] || die 'The legacy wave must differ from the cold update revision.'
                launch_operation update --cold "$revision" '' '' '' "$retire_wave"
            else
                launch_operation update --cold "$revision" "$config"
            fi
            if [ -n "$inventory" ]; then exec "$BIN" node coordinator migrate "$inventory"; fi
            exit $?
        fi
        if [ "$#" -eq 3 ] && [ "$1" = --local-only ] && [ "$2" = --package ]; then
            package=$(realpath -e -- "$3")
            [ -f "$package" ] || die 'Укажите файл комплекта PNT.'
            launch_operation update --package "$package" --local-only
            exit $?
        fi
        if [ "$#" -eq 2 ] && [ "$1" = --package ]; then
            package=$(realpath -e -- "$2")
            [ -f "$package" ] || die 'Укажите файл комплекта PNT.'
            launch_operation update --package "$package"
            exit $?
        fi
        [ "$#" -eq 0 ] || die 'Use update, update --check, update --cold or update --local-only --package FILE.'
        exec "$BIN" update ;;
    _worker) worker "$@" ;;
    _kit-dependencies) [ "$#" -eq 1 ] || die 'Specify a release build directory.'; download_kit_dependencies "$1" ;;
    _worker-current) worker update "$1" "${2:-}" current ;;
    start) require_root; systemctl start pnt.service ;;
    stop) require_root; systemctl stop pnt.service ;;
    restart) require_root; systemctl restart pnt.service ;;
    status)
        systemctl status --no-pager --full pnt.service || true
        if [ -d "$OPERATIONS" ]; then
            latest=$(ls -t "$OPERATIONS"/*.progress 2>/dev/null | head -n 1 || true)
            if [ -n "$latest" ]; then printf '\nПоследняя операция:\n'; cat "$latest"; fi
        fi ;;
    help|--help|-h|'') usage ;;
    *) usage >&2; exit 2 ;;
esac
