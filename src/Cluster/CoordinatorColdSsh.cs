using System.Diagnostics;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Pnt.Update;

namespace Pnt.Cluster;

internal sealed record ColdPeer(string Node, string Platform, string Destination, string? Fingerprint = null);
internal sealed record ColdBundle(string Package, string Assignment, string Revision, string Target, string Digest);
internal sealed record ColdPrepared(ColdPeer Peer, Guid Stage, string Revision, string Target, string Digest, string AssignmentDigest,
    string Cluster);
internal sealed class ColdInstallFailedException(string message) : IOException(message);
internal sealed class ColdInstallPendingException(string message, Exception? cause = null) : IOException(message, cause);

internal static partial class CoordinatorColdSsh
{
    const int AssignmentLimit = 1024 * 1024;
    const string Operating = "PNT-COLD:operating";
    const string Succeeded = "PNT-COLD:success";
    const string FailedStopped = "PNT-COLD:failed-stopped ";
    static readonly TimeSpan CommandLimit = TimeSpan.FromMinutes(2);
    static readonly TimeSpan TransferLimit = TimeSpan.FromMinutes(10);
    static readonly TimeSpan InstallLimit = TimeSpan.FromMinutes(45);

    [GeneratedRegex(@"^(?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}@)?(?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}|\[[0-9A-Fa-f:]+\])$", RegexOptions.CultureInvariant)]
    private static partial Regex DestinationPattern();

    internal static bool ValidDestination(string? value) => value is { Length: > 0 and <= 255 } && DestinationPattern().IsMatch(value);

    internal static async Task<ColdPrepared> Prepare(ColdPeer peer, ColdBundle bundle, CancellationToken token, Guid? stage = null)
    {
        ValidatePeer(peer);
        if (!IsHex(bundle.Digest, 64) || !CoordinatorRelease.IsTarget(bundle.Target) ||
            peer.Platform != (IsWindows(bundle.Target) ? "windows" : "linux"))
            throw new ArgumentException("Платформа или контрольная сумма комплекта не соответствует узлу.");
        if (await CoordinatorRelease.Verify(bundle.Package, bundle.Revision, bundle.Target, token) != bundle.Digest)
            throw new InvalidDataException("Контрольная сумма комплекта холодного обновления не совпала.");
        byte[] assignment;
        await using (var file = File.OpenRead(bundle.Assignment))
        {
            if (file.Length is <= 0 or > AssignmentLimit)
                throw new InvalidDataException("Недопустимый размер назначения холодного обновления.");
            assignment = new byte[(int)file.Length];
            await file.ReadExactlyAsync(assignment, token);
        }
        var handoff = JsonSerializer.Deserialize<CoordinatorHandoff>(assignment, App.Json);
        var configuration = handoff?.State?.Configuration;
        if (configuration is null || handoff!.Target != peer.Node || configuration.Release != bundle.Revision ||
            configuration.Mode != CoordinatorState.Audit || !IsHex(configuration.Cluster, 32) ||
            configuration.Members?.SingleOrDefault(member => member.Node == peer.Node) is not { } member ||
            !IsHex(member.Fingerprint, 64, anyCase: true) ||
            peer.Fingerprint is not null && !string.Equals(peer.Fingerprint, member.Fingerprint, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Назначение не соответствует узлу или ревизии холодного обновления.");
        var signer = configuration.Members.SingleOrDefault(candidate => candidate.Node == configuration.Coordinator);
        if (signer is null || !CoordinatorMigration.Verify(CoordinatorMigration.HandoffData(handoff.Target, handoff.State),
            signer.Node, signer.Fingerprint, handoff.Certificate, handoff.Signature))
            throw new InvalidDataException("Назначение не подписано указанным координатором PNT.");
        var actualPeer = peer with { Fingerprint = member.Fingerprint.ToUpperInvariant() };
        var prepared = new ColdPrepared(actualPeer, stage ?? Guid.NewGuid(), bundle.Revision, bundle.Target, bundle.Digest,
            Convert.ToHexStringLower(SHA256.HashData(assignment)), configuration.Cluster);
        if (await Execute(prepared, LinuxStart, WindowsStart, token) == "PNT-COLD:prepared") return prepared;
        await using (var package = File.OpenRead(bundle.Package))
            await Upload(prepared, package, uploadAssignment: false, token);
        using (var contents = new MemoryStream(assignment, writable: false))
            await Upload(prepared, contents, uploadAssignment: true, token);
        await Execute(prepared, LinuxPrepare, WindowsPrepare, token);
        return prepared;
    }

    internal static async Task Freeze(ColdPrepared prepared, CancellationToken token) =>
        _ = await Execute(prepared, LinuxFreeze, WindowsFreeze, token);

    internal static async Task Install(ColdPrepared prepared, CancellationToken token)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(InstallLimit);
        try
        {
            var status = await Execute(prepared, LinuxInstall, WindowsInstall, deadline.Token);
            while (status == Operating)
            {
                await Task.Delay(TimeSpan.FromSeconds(3), deadline.Token);
                status = await Execute(prepared, LinuxInspect, WindowsInspect, deadline.Token);
            }
            if (status.StartsWith(FailedStopped, StringComparison.Ordinal))
                throw new ColdInstallFailedException($"Установка на узле {prepared.Peer.Node} завершилась ошибкой. Служба остановлена, её автозапуск отключён. {status[FailedStopped.Length..]}");
            if (status != Succeeded)
                throw new ColdInstallPendingException($"Узел {prepared.Peer.Node} не подтвердил установку (этап {prepared.Stage:N}). {status}");
        }
        catch (OperationCanceledException error) when (!token.IsCancellationRequested)
        {
            throw new ColdInstallPendingException($"Истекло время ожидания узла {prepared.Peer.Node} (этап {prepared.Stage:N}). " +
                "Местный исполнитель мог продолжить установку.", error);
        }
    }

    internal static async Task Cleanup(ColdPrepared prepared, CancellationToken token) =>
        _ = await Execute(prepared, LinuxCleanup, WindowsCleanup, token);

    static async Task Upload(ColdPrepared prepared, Stream input, bool uploadAssignment, CancellationToken token)
    {
        var file = uploadAssignment ? "assignment.json" : IsWindows(prepared.Target) ? "release.zip" : "release.tar.gz";
        var hash = uploadAssignment ? prepared.AssignmentDigest : prepared.Digest;
        var temporary = ".upload-" + Guid.NewGuid().ToString("N");
        await Execute(prepared, $"file='{file}'\nhash='{hash}'\npart='{temporary}'\n" + LinuxUpload,
            $"$file='{file}'\n$hash='{hash}'\n$part='{temporary}'\n" + WindowsUpload, token, input);
    }

    static Task<string> Execute(ColdPrepared prepared, string linux, string windows, CancellationToken token, Stream? input = null)
    {
        ValidatePrepared(prepared);
        var stage = prepared.Stage.ToString("N");
        var descriptor = string.Join(':', prepared.Peer.Node, prepared.Peer.Fingerprint, prepared.Cluster, prepared.Revision,
            prepared.Target, prepared.Digest, prepared.AssignmentDigest);
        var marker = Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(descriptor)));
        if (IsWindows(prepared.Target))
        {
            var script = $"""
                $id='{stage}'
                $node='{prepared.Peer.Node}'
                $fingerprint='{prepared.Peer.Fingerprint}'
                $cluster='{prepared.Cluster}'
                $revision='{prepared.Revision}'
                $target='{prepared.Target}'
                $archiveHash='{prepared.Digest}'
                $assignmentHash='{prepared.AssignmentDigest}'
                $marker='{marker}'
                """ + "\n" + WindowsCommon + "\n" + windows;
            var length = Encoding.UTF8.GetByteCount(script);
            var frame = new byte[sizeof(int) + length];
            BinaryPrimitives.WriteInt32LittleEndian(frame, length);
            Encoding.UTF8.GetBytes(script, frame.AsSpan(sizeof(int)));
            var command = "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand " +
                Convert.ToBase64String(Encoding.Unicode.GetBytes(WindowsLauncher));
            return Ssh(prepared.Peer, command, frame, input, token);
        }
        var linuxCommand = "sh -c " + PosixQuote($"""
                id='{stage}'
                node='{prepared.Peer.Node}'
                fingerprint='{prepared.Peer.Fingerprint}'
                cluster='{prepared.Cluster}'
                revision='{prepared.Revision}'
                target='{prepared.Target}'
                archive_hash='{prepared.Digest}'
                assignment_hash='{prepared.AssignmentDigest}'
                marker='{marker}'
                """ + "\n" + LinuxCommon + "\n" + linux);
        return Ssh(prepared.Peer, linuxCommand, ReadOnlyMemory<byte>.Empty, input, token);
    }

    static async Task<string> Ssh(ColdPeer peer, string command, ReadOnlyMemory<byte> frame, Stream? input, CancellationToken token)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(input is null ? CommandLimit : TransferLimit);
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo("ssh")
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true,
                RedirectStandardOutput = true, RedirectStandardError = true, StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            }
        };
        string[] args = ["-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10",
            "-o", "ConnectionAttempts=1", "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no", "-o", "ForwardX11=no",
            "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
            "-o", "PermitLocalCommand=no", "-o", "UpdateHostKeys=no", "--", peer.Destination, command];
        foreach (var argument in args) process.StartInfo.ArgumentList.Add(argument);
        try
        {
            deadline.Token.ThrowIfCancellationRequested();
            if (!process.Start()) throw new IOException("Не удалось запустить OpenSSH.");
        }
        catch (System.ComponentModel.Win32Exception error)
        { throw new IOException("OpenSSH недоступен на узле, запускающем холодный переход.", error); }
        var output = process.StandardOutput.ReadToEndAsync(deadline.Token);
        var errors = process.StandardError.ReadToEndAsync(deadline.Token);
        var uploaded = SendInput(process, frame, input, deadline.Token);
        try
        {
            await process.WaitForExitAsync(deadline.Token);
            var response = (await output).Trim();
            var diagnostics = (await errors).Trim();
            var transferError = await uploaded;
            if (process.ExitCode != 0)
            {
                var detail = diagnostics.Length == 0 ? response : diagnostics;
                throw new IOException($"SSH {peer.Node} завершился с кодом {process.ExitCode}. {detail[^Math.Min(detail.Length, 1600)..]}");
            }
            if (transferError is not null) throw new IOException($"Не удалось передать данные по SSH узлу {peer.Node}.", transferError);
            return response;
        }
        catch (OperationCanceledException error)
        {
            try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
            catch (Exception cleanup) when (cleanup is InvalidOperationException or System.ComponentModel.Win32Exception) { }
            if (token.IsCancellationRequested) throw;
            throw new IOException($"Истекло время команды SSH на узле {peer.Node}.", error);
        }
    }

    static async Task<IOException?> SendInput(Process process, ReadOnlyMemory<byte> frame, Stream? input, CancellationToken token)
    {
        try
        {
            await using var output = process.StandardInput.BaseStream;
            if (!frame.IsEmpty) await output.WriteAsync(frame, token);
            if (input is not null) await input.CopyToAsync(output, token);
            return null;
        }
        catch (IOException error) { return error; }
    }

    static string PosixQuote(string script) => "'" + script.Replace("'", "'\"'\"'", StringComparison.Ordinal) + "'";

    // OpenSSH on Windows commonly invokes cmd.exe, whose command line is limited. The short
    // launcher consumes only the fixed script frame, leaving any package bytes in the same stream.
    const string WindowsLauncher = """
        $ErrorActionPreference='Stop'
        $PntColdInput=[Console]::OpenStandardInput()
        $reader=[IO.BinaryReader]::new($PntColdInput,[Text.Encoding]::UTF8,$true)
        try {
            $length=$reader.ReadInt32()
            if($length -le 0 -or $length -gt 65536){throw 'Invalid cold update script frame.'}
            $bytes=$reader.ReadBytes($length)
            if($bytes.Length -ne $length){throw 'Incomplete cold update script frame.'}
        }finally{$reader.Dispose()}
        & ([ScriptBlock]::Create([Text.Encoding]::UTF8.GetString($bytes)))
        """;

    static bool IsWindows(string target) => target.StartsWith("win-", StringComparison.Ordinal);
    static bool IsHex(string? value, int length, bool anyCase = false) => value?.Length == length &&
        value.All(ch => anyCase ? char.IsAsciiHexDigit(ch) : char.IsAsciiHexDigitLower(ch));

    static void ValidatePeer(ColdPeer peer)
    {
        if (!IsHex(peer.Node, 16) || peer.Platform is not ("linux" or "windows") ||
            !ValidDestination(peer.Destination) ||
            peer.Fingerprint is not null && !IsHex(peer.Fingerprint, 64, anyCase: true))
            throw new ArgumentException("Укажите существующий узел и допустимую SSH-цель, например user@host или SSH-алиас.");
    }

    static void ValidatePrepared(ColdPrepared state)
    {
        ValidatePeer(state.Peer);
        if (state.Stage == Guid.Empty || !IsHex(state.Revision, 40) || !IsHex(state.Digest, 64) || !IsHex(state.AssignmentDigest, 64) ||
            !IsHex(state.Cluster, 32) || !IsHex(state.Peer.Fingerprint, 64, anyCase: true) || !CoordinatorRelease.IsTarget(state.Target) ||
            state.Peer.Platform != (IsWindows(state.Target) ? "windows" : "linux"))
            throw new ArgumentException("Некорректный этап холодного перехода.");
    }

    const string LinuxCommon = """
        set -eu
        export LC_ALL=C
        umask 077
        stage="/var/tmp/pnt-cold-$id"
        operations=/var/lib/pnt/operations
        pnt=/usr/local/bin/pnt
        unit="pnt-operation-$id"
        fail() { printf '%s\n' "$*" >&2; exit 1; }
        [ "$(id -u)" = 0 ] || fail 'The SSH account must be root on this Debian node.'
        [ -x "$pnt" ] || fail 'The existing PNT executable is unavailable.'
        service_state() { systemctl show -p ActiveState --value pnt.service; }
        service_mode() { systemctl show -p UnitFileState --value pnt.service; }
        check_stage() {
            [ -d "$stage" ] && [ ! -L "$stage" ] && [ "$(stat -c '%u:%a' "$stage")" = 0:700 ] ||
                fail 'The private cold update staging directory is unavailable.'
        }
        lock_stage() {
            check_stage
            exec 9>"$stage/lock"
            flock -n 9 || fail 'Another command is already using this cold update stage.'
        }
        stamp() { printf '%s\n' "$marker" > "$stage/$1"; }
        matches() { [ -f "$stage/$1" ] && [ ! -L "$stage/$1" ] && [ "$(cat "$stage/$1")" = "$marker" ]; }
        require_stamp() { matches "$1" || fail "The cold update stage does not match $1."; }
        check_hash() {
            [ -f "$1" ] && [ ! -L "$1" ] || fail 'A staged file is missing or is not a regular file.'
            sum=$(sha256sum < "$1")
            [ "${sum%% *}" = "$2" ] || fail 'A staged file SHA-256 does not match.'
        }
        check_files() {
            check_hash "$stage/release.tar.gz" "$archive_hash"
            check_hash "$stage/assignment.json" "$assignment_hash"
        }
        check_identity() {
            [ "$(service_state)" = active ] || fail 'PNT is not active for the remote identity check.'
            [ "$("$pnt" identity)" = "$node" ] || fail 'Wrong PNT node at this SSH destination.'
            [ "$("$pnt" identity --fingerprint)" = "$fingerprint" ] || fail 'The certificate of the remote PNT node has changed.'
            membership=$("$pnt" node status --require-cluster)
            printf '%s\n' "$membership" | grep -Eq '^[^:]*: '"$cluster"'$' || fail 'The remote node belongs to another PNT cluster.'
        }
        saved_start_mode() {
            [ -f "$stage/start-mode" ] && [ ! -L "$stage/start-mode" ] || fail 'The cold update startup mode was not recorded.'
            mode=$(cat "$stage/start-mode")
            case "$mode" in enabled|enabled-runtime|disabled) printf '%s\n' "$mode" ;; *) fail 'Invalid saved PNT startup mode.' ;; esac
        }
        capture_start_mode() {
            if [ -e "$stage/start-mode" ] || [ -L "$stage/start-mode" ]; then
                saved_start_mode >/dev/null
            else
                mode=$(service_mode)
                case "$mode" in enabled|enabled-runtime|disabled) ;; *) fail 'Unsupported PNT unit startup mode.' ;; esac
                temporary=$(mktemp "$stage/.start-mode.XXXXXX")
                printf '%s\n' "$mode" > "$temporary"
                mv -- "$temporary" "$stage/start-mode"
            fi
        }
        fence_service() {
            if [ "$(service_mode)" != disabled ] || [ "$(service_state)" != inactive ]; then
                systemctl --runtime disable pnt.service >/dev/null
                systemctl disable --now pnt.service >/dev/null
                if [ "$(service_state)" = failed ]; then systemctl reset-failed pnt.service >/dev/null; fi
            fi
            [ "$(service_mode)" = disabled ] && [ "$(service_state)" = inactive ] || fail 'PNT is not durably stopped.'
        }
        check_release() {
            version=$("$pnt" --version) || fail 'PNT did not report its installed revision.'
            case "$version" in *+"$revision") ;; *) fail 'PNT returned the wrong installed revision.' ;; esac
        }
        check_cold_readiness() {
            for attempt in 1 2 3 4 5; do
                if ( check_identity; "$pnt" _coordinator-bootstrap verify "$revision" >/dev/null ); then return 0; fi
                if [ "$attempt" != 5 ]; then sleep 1; fi
            done
            return 1
        }
        finish_install() {
            if [ ! -e "$stage/start-mode" ] || matches autostart-restored; then
                check_release
                check_identity
                return
            fi
            if ! ( check_release ); then fence_service; fail 'The installed service identity could not be confirmed.'; fi
            if [ "$(service_state)" != active ]; then
                if ! systemctl start pnt.service >/dev/null; then fence_service; fail 'The updated PNT service could not be restarted.'; fi
            fi
            if ! check_cold_readiness; then
                fence_service
                fail 'The running service did not confirm the signed cold assignment.'
            fi
            mode=$(saved_start_mode)
            case "$mode" in
                enabled) systemctl enable pnt.service >/dev/null ;;
                enabled-runtime) systemctl --runtime enable pnt.service >/dev/null ;;
                disabled) [ "$(service_mode)" = disabled ] || systemctl disable pnt.service >/dev/null ;;
            esac
            [ "$(service_mode)" = "$mode" ] || fail 'The saved PNT startup mode could not be restored.'
            stamp autostart-restored
        }
        report() {
            if systemctl is-active --quiet "$unit"; then
                printf '%s\n' 'PNT-COLD:operating'
            elif [ -s "$operations/$id.result" ]; then
                result=$(cat "$operations/$id.result")
                if [ "$result" = 0 ]; then
                    if [ ! -e "$stage/start-mode" ] || matches autostart-restored; then
                        finish_install
                    elif ! ( finish_install ); then
                        fence_service
                        printf 'PNT-COLD:failed-stopped The updated service or its restored startup mode could not be confirmed. Journal: %s/%s.log\n' "$operations" "$id"
                        return
                    fi
                    printf '%s\n' 'PNT-COLD:success'
                else
                    fence_service
                    printf 'PNT-COLD:failed-stopped Installer result %s. Journal: %s/%s.log\n' "$result" "$operations" "$id"
                fi
            else
                fence_service
                printf 'PNT-COLD:failed-stopped The detached installer ended without a result. Journal: %s/%s.log\n' "$operations" "$id"
            fi
        }
        """;

    const string LinuxStart = """
        [ "$(systemctl show -p LoadState --value pnt.service)" = loaded ] || fail 'The PNT service is unavailable.'
        for command in flock stat sha256sum systemd-run tar df; do
            command -v "$command" > /dev/null || fail "Missing remote command: $command."
        done
        [ -r /etc/os-release ] || fail 'Cannot identify the remote Linux distribution.'
        . /etc/os-release
        case "$(uname -m)" in x86_64) arch=x64 ;; aarch64) arch=arm64 ;; *) fail 'Unsupported Debian architecture.' ;; esac
        [ "$ID" = debian ] && [ "linux-$arch-debian$VERSION_ID" = "$target" ] || fail 'The remote Debian platform does not match the release kit.'
        if [ -e "$stage" ] || [ -L "$stage" ]; then
            check_stage
            if [ -e "$stage/prepared" ]; then
                lock_stage
                require_stamp prepared
                if [ -s "$operations/$id.result" ] && [ "$(cat "$operations/$id.result")" = 0 ]; then
                    [ "$(report)" = 'PNT-COLD:success' ] || fail 'The completed installation no longer matches this stage.'
                else
                    check_files
                fi
                printf '%s\n' 'PNT-COLD:prepared'
                exit 0
            fi
        fi
        check_identity
        if [ ! -d "$stage" ]; then mkdir -m 700 -- "$stage" || check_stage; fi
        lock_stage
        if [ -e "$stage/descriptor" ]; then require_stamp descriptor; else stamp descriptor; fi
        """;

    const string LinuxUpload = """
        lock_stage
        require_stamp descriptor
        if [ -e "$stage/$file" ] || [ -L "$stage/$file" ]; then
            check_hash "$stage/$file" "$hash"
            cat >/dev/null
        else
            trap 'rm -f -- "$stage/$part"' EXIT
            ( set -C; cat > "$stage/$part" )
            check_hash "$stage/$part" "$hash"
            ln -- "$stage/$part" "$stage/$file"
        fi
        """;

    const string LinuxPrepare = """
        lock_stage
        require_stamp descriptor
        check_files
        check_identity
        stamp prepared
        """;

    const string LinuxFreeze = """
        lock_stage
        require_stamp prepared
        [ ! -e "$stage/started" ] || fail 'Installation has already been requested for this stage.'
        check_files
        if ! matches freeze-intent || [ "$(service_state)" = active ]; then
            check_identity
        fi
        capture_start_mode
        stamp freeze-intent
        fence_service
        stamp frozen
        """;

    const string LinuxInstall = """
        lock_stage
        require_stamp frozen
        if [ -e "$stage/started" ]; then
            require_stamp started
            report
            exit 0
        fi
        if [ "$(service_state)" = active ]; then check_identity; fi
        capture_start_mode
        fence_service
        check_files
        [ ! -e "$operations/$id.result" ] || fail 'A previous installer result unexpectedly uses this stage ID.'
        install -d -m 700 "$stage/install"
        tar --no-same-owner --no-same-permissions -xzf "$stage/release.tar.gz" -C "$stage/install" pnt.sh deploy/operation-ui.sh
        stamp started
        systemd-run --unit="$unit" --collect --property=Type=exec --property=RuntimeMaxSec=2400 --setenv=PNT_INVOKER=root \
            /bin/sh "$stage/install/pnt.sh" _worker update "$id" --cold "$revision" "$stage/assignment.json" "$stage/release.tar.gz" "$archive_hash" >/dev/null
        printf '%s\n' 'PNT-COLD:operating'
        """;

    const string LinuxInspect = """
        lock_stage
        require_stamp frozen
        require_stamp started
        report
        """;

    const string LinuxCleanup = """
        lock_stage
        require_stamp started
        [ "$(report)" = 'PNT-COLD:success' ] && ! systemctl is-active --quiet "$unit" ||
            fail 'Only a confirmed terminal installation can be cleaned up.'
        if [ -e "$stage/install" ]; then
            [ -d "$stage/install" ] && [ ! -L "$stage/install" ] || fail 'Invalid staged installer directory.'
            if [ -e "$stage/install/deploy" ]; then
                [ -d "$stage/install/deploy" ] && [ ! -L "$stage/install/deploy" ] || fail 'Invalid staged installer directory.'
                rm -f -- "$stage/install/deploy/operation-ui.sh"
                rmdir -- "$stage/install/deploy"
            fi
            rm -f -- "$stage/install/pnt.sh"
            rmdir -- "$stage/install"
        fi
        rm -f -- "$stage/release.tar.gz" "$stage/assignment.json"
        """;

    const string WindowsCommon = """
        $ErrorActionPreference='Stop'
        [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
        $OutputEncoding=[Console]::OutputEncoding
        $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
        if(!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'The SSH account must be elevated on this Windows node.'}
        $root=Join-Path $env:ProgramData 'PNT'
        $operations=Join-Path $root 'operations'
        $stage=Join-Path $operations ('cold-'+$id)
        $exe=Join-Path $root 'app\pnt.exe'
        $task='PNT-Cold-'+$id
        if(!(Test-Path -LiteralPath $exe -PathType Leaf)){throw 'The existing PNT executable is unavailable.'}
        function Assert-Directory([string]$Path){
            $item=Get-Item -LiteralPath $Path -Force
            if(!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Invalid cold update directory.'}
        }
        function Lock-Stage {
            Assert-Directory $root
            Assert-Directory $operations
            Assert-PrivateStage
            $script:stageLock=[IO.File]::Open((Join-Path $stage 'lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
        }
        function Assert-PrivateStage {
            Assert-Directory $stage
            $acl=[IO.Directory]::GetAccessControl($stage)
            $sidType=[Security.Principal.SecurityIdentifier]
            $allowed=@('S-1-5-18','S-1-5-32-544')
            $owner=$acl.GetOwner($sidType).Value
            if(!$acl.AreAccessRulesProtected -or ($owner -notin $allowed -and $owner -ne $principal.Identity.User.Value)){
                throw 'The cold update staging directory is not private.'
            }
            foreach($rule in $acl.GetAccessRules($true,$true,$sidType)){
                if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $allowed){throw 'The cold update staging directory is not private.'}
            }
        }
        function Assert-Stage([string]$Name){
            $path=Join-Path $stage $Name
            $item=Get-Item -LiteralPath $path -Force
            if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or [IO.File]::ReadAllText($path) -cne $marker){
                throw "The cold update stage does not match $Name."
            }
        }
        function Stamp([string]$Name){[IO.File]::WriteAllText((Join-Path $stage $Name),$marker)}
        function Check-Hash([string]$Path,[string]$Hash){
            $item=Get-Item -LiteralPath $Path -Force
            if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ne $Hash){throw 'A staged file SHA-256 does not match.'}
        }
        function Check-Files {
            Check-Hash (Join-Path $stage 'release.zip') $archiveHash
            Check-Hash (Join-Path $stage 'assignment.json') $assignmentHash
        }
        function Service-State { return (Get-Service -Name PNT).Status }
        function Service-Mode {
            switch([string](Get-Service -Name PNT).StartType){
                'Automatic' {
                    $delay=Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\PNT' -Name DelayedAutoStart -ErrorAction SilentlyContinue
                    if($delay -eq 1){return 'delayed-auto'}
                    return 'auto'
                }
                'Manual' {return 'demand'}
                'Disabled' {return 'disabled'}
                default {throw 'Unsupported PNT service startup mode.'}
            }
        }
        function Saved-StartupMode {
            $path=Join-Path $stage 'start-mode'
            $item=Get-Item -LiteralPath $path -Force
            if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Invalid saved PNT startup mode.'}
            $mode=[IO.File]::ReadAllText($path)
            if($mode -cnotin @('auto','delayed-auto','demand','disabled')){throw 'Invalid saved PNT startup mode.'}
            return $mode
        }
        function Save-StartupMode {
            $path=Join-Path $stage 'start-mode'
            if(Test-Path -LiteralPath $path){$null=Saved-StartupMode;return}
            $temporary=Join-Path $stage ('.start-mode-'+[guid]::NewGuid().ToString('N'))
            [IO.File]::WriteAllText($temporary,(Service-Mode))
            [IO.File]::Move($temporary,$path)
        }
        function Fence-Service {
            if((Service-Mode) -ne 'disabled'){Set-Service -Name PNT -StartupType Disabled}
            if((Service-State) -ne 'Stopped'){Stop-Service -Name PNT}
            if((Service-Mode) -ne 'disabled' -or (Service-State) -ne 'Stopped'){throw 'PNT is not durably stopped.'}
        }
        function Check-Identity {
            if((Service-State) -ne 'Running'){throw 'PNT is not active for the remote identity check.'}
            if((& $exe identity) -cne $node -or $LASTEXITCODE -ne 0){throw 'Wrong PNT node at this SSH destination.'}
            if((& $exe identity --fingerprint) -ne $fingerprint -or $LASTEXITCODE -ne 0){throw 'The certificate of the remote PNT node has changed.'}
            $membership=@(& $exe node status --require-cluster)
            if($LASTEXITCODE -ne 0 -or !($membership -match ("^[^:]*: "+$cluster+"$"))){throw 'The remote node belongs to another PNT cluster.'}
        }
        function Check-Release {
            $version=& $exe --version
            if($LASTEXITCODE -ne 0 -or !([string]$version).EndsWith('+'+$revision,[StringComparison]::Ordinal)){
                throw 'PNT returned the wrong installed revision.'
            }
        }
        function Finish-Install {
            $modePath=Join-Path $stage 'start-mode'
            if(!(Test-Path -LiteralPath $modePath) -or (Test-Path -LiteralPath (Join-Path $stage 'autostart-restored'))){
                if(Test-Path -LiteralPath $modePath){Assert-Stage autostart-restored}
                Check-Release
                Check-Identity
                return
            }
            try{
                Check-Release
                if((Service-State) -ne 'Running'){
                    if((Service-Mode) -eq 'disabled'){Set-Service -Name PNT -StartupType Manual}
                    Start-Service -Name PNT
                }
                for($attempt=1;$attempt -le 5;$attempt++){
                    try{
                        Check-Identity
                        & $exe _coordinator-bootstrap verify $revision *> $null
                        if($LASTEXITCODE -ne 0){throw 'The running service did not confirm the signed cold assignment.'}
                        break
                    }catch{
                        if($attempt -eq 5){throw}
                        Start-Sleep -Seconds 1
                    }
                }
                $mode=Saved-StartupMode
                if((Service-Mode) -ne $mode){
                    & sc.exe config PNT start= $mode | Out-Null
                    if($LASTEXITCODE -ne 0 -or (Service-Mode) -ne $mode){throw 'The saved PNT startup mode could not be restored.'}
                }
                Stamp autostart-restored
            }catch{Fence-Service;throw}
        }
        function Report {
            $resultPath=Join-Path $operations ($id+'.result')
            $scheduler=Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
            if($scheduler.State -in @('Running','Queued')){Write-Output 'PNT-COLD:operating';return}
            if((Test-Path -LiteralPath $resultPath -PathType Leaf) -and (Get-Item -LiteralPath $resultPath).Length -gt 0){
                $result=[IO.File]::ReadAllText($resultPath).Trim()
                if($result -eq '0'){
                    $first=(Test-Path -LiteralPath (Join-Path $stage 'start-mode')) -and !(Test-Path -LiteralPath (Join-Path $stage 'autostart-restored'))
                    try{Finish-Install}
                    catch{
                        if(!$first){throw}
                        Fence-Service
                        Write-Output "PNT-COLD:failed-stopped The updated service or its restored startup mode could not be confirmed. Journal: $stage\install.log"
                        return
                    }
                    Write-Output 'PNT-COLD:success'
                }else{
                    Fence-Service
                    Write-Output "PNT-COLD:failed-stopped Installer result $result. Journal: $stage\install.log"
                }
            }elseif((Get-Item -LiteralPath (Join-Path $stage 'started')).LastWriteTimeUtc -gt [DateTime]::UtcNow.AddSeconds(-20)){
                Write-Output 'PNT-COLD:operating'
            }else{
                Fence-Service
                Write-Output "PNT-COLD:failed-stopped The detached installer ended without a result. Journal: $stage\install.log"
            }
        }
        function Extract-Kit([string[]]$Files,[string]$Target){
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            $archive=[IO.Compression.ZipFile]::OpenRead((Join-Path $stage 'release.zip'))
            try{
                foreach($file in $Files){
                    $entry=$archive.GetEntry($file)
                    if(!$entry){throw 'The required Windows installer file is missing.'}
                    $destination=Join-Path $Target $file
                    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($destination)) | Out-Null
                    [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$destination,$true)
                }
            }finally{$archive.Dispose()}
        }
        function Check-Runtime {
            $private=Join-Path $stage ('runtime-'+[guid]::NewGuid().ToString('N'))
            $candidate=Join-Path $private 'pnt.exe'
            try{
                Extract-Kit @('pnt.exe') $private
                & $candidate _prepare-windows-runtime $private --offline
                if($LASTEXITCODE -ne 0){throw 'The target Windows drivers are not ready for an offline update.'}
            }finally{
                if(Test-Path -LiteralPath $candidate){Remove-Item -LiteralPath $candidate -Force}
                if(Test-Path -LiteralPath $private){Remove-Item -LiteralPath $private -Force}
            }
        }
        """;

    const string WindowsStart = """
        $arch=if($env:PROCESSOR_ARCHITEW6432){$env:PROCESSOR_ARCHITEW6432}else{$env:PROCESSOR_ARCHITECTURE}
        $platform=switch($arch){'AMD64'{'win-x64'} 'ARM64'{'win-arm64'} default{throw 'Unsupported Windows architecture.'}}
        if($platform -ne $target){throw 'The remote Windows platform does not match the release kit.'}
        if((Get-Service -Name Schedule).Status -ne 'Running'){throw 'The Windows Task Scheduler is unavailable.'}
        Get-Command Register-ScheduledTask,Start-ScheduledTask -ErrorAction Stop | Out-Null
        Assert-Directory $root
        if(Test-Path -LiteralPath $stage){
            Assert-Directory $operations
            Assert-PrivateStage
            if(Test-Path -LiteralPath (Join-Path $stage 'prepared')){
                Lock-Stage
                Assert-Stage prepared
                $existingResult=Join-Path $operations ($id+'.result')
                if((Test-Path -LiteralPath $existingResult -PathType Leaf) -and [IO.File]::ReadAllText($existingResult).Trim() -eq '0'){
                    if((Report) -ne 'PNT-COLD:success'){throw 'The completed installation no longer matches this stage.'}
                }else{Check-Files}
                Write-Output 'PNT-COLD:prepared'
                exit 0
            }
        }
        Check-Identity
        if(!(Test-Path -LiteralPath $operations)){[IO.Directory]::CreateDirectory($operations) | Out-Null}
        Assert-Directory $operations
        if(!(Test-Path -LiteralPath $stage)){
            $acl=[Security.AccessControl.DirectorySecurity]::new()
            $acl.SetAccessRuleProtection($true,$false)
            foreach($sid in @('S-1-5-18','S-1-5-32-544')){
                $identity=[Security.Principal.SecurityIdentifier]::new($sid)
                $inherit=[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
                $rule=[Security.AccessControl.FileSystemAccessRule]::new($identity,'FullControl',$inherit,'None','Allow')
                $acl.AddAccessRule($rule)
            }
            [IO.Directory]::CreateDirectory($stage,$acl) | Out-Null
        }
        Lock-Stage
        if(Test-Path -LiteralPath (Join-Path $stage 'descriptor')){Assert-Stage descriptor}else{Stamp descriptor}
        """;

    const string WindowsUpload = """
        Lock-Stage
        Assert-Stage descriptor
        $destination=Join-Path $stage $file
        $temporary=Join-Path $stage $part
        $inputStream=$PntColdInput
        try{
            if(Test-Path -LiteralPath $destination){
                Check-Hash $destination $hash
                $inputStream.CopyTo([IO.Stream]::Null)
            }else{
                $outputStream=[IO.File]::Open($temporary,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
                try{$inputStream.CopyTo($outputStream)}finally{$outputStream.Dispose()}
                Check-Hash $temporary $hash
                [IO.File]::Move($temporary,$destination)
            }
        }finally{
            $inputStream.Dispose()
            if(Test-Path -LiteralPath $temporary){Remove-Item -LiteralPath $temporary -Force}
        }
        """;

    const string WindowsPrepare = """
        Lock-Stage
        Assert-Stage descriptor
        Check-Files
        Check-Identity
        Check-Runtime
        Stamp prepared
        """;

    const string WindowsFreeze = """
        Lock-Stage
        Assert-Stage prepared
        if(Test-Path -LiteralPath (Join-Path $stage 'started')){throw 'Installation has already been requested for this stage.'}
        Check-Files
        if(!(Test-Path -LiteralPath (Join-Path $stage 'freeze-intent')) -or (Service-State) -eq 'Running'){
            Check-Identity
        }else{
            Assert-Stage freeze-intent
        }
        Save-StartupMode
        Stamp freeze-intent
        Fence-Service
        Stamp frozen
        """;

    const string WindowsInstall = """
        Lock-Stage
        Assert-Stage frozen
        if(Test-Path -LiteralPath (Join-Path $stage 'started')){
            Assert-Stage started
            Report
            exit 0
        }
        if((Service-State) -eq 'Running'){Check-Identity}
        Save-StartupMode
        Fence-Service
        Check-Files
        if((Test-Path -LiteralPath (Join-Path $operations ($id+'.result'))) -or
            (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue)){throw 'A previous installer unexpectedly uses this stage ID.'}
        $install=Join-Path $stage 'install'
        Extract-Kit @('deploy/pnt.ps1','deploy/access.ps1','deploy/operation-ui.ps1') $install
        $runner=Join-Path $stage 'install.ps1'
        $run=@'
        $ErrorActionPreference='Stop'
        $installer=Join-Path $PSScriptRoot 'install\deploy\pnt.ps1'
        $archive=Join-Path $PSScriptRoot 'release.zip'
        $assignment=Join-Path $PSScriptRoot 'assignment.json'
        $log=Join-Path $PSScriptRoot 'install.log'
        $worker=@{Action='update';Worker=$true;Operation='@ID@';LocalOnly=$true;ComponentPackage=$archive;ComponentSha256='@DIGEST@';CoordinatorConfig=$assignment}
        $result=Join-Path (Split-Path $PSScriptRoot -Parent) '@ID@.result'
        $success=$false
        try{
            $service=Get-Service -Name PNT
            if($service.Status -ne 'Stopped' -or $service.StartType -ne 'Disabled'){throw 'PNT is not durably stopped.'}
            Set-Service -Name PNT -StartupType Manual
            & $installer @worker *> $log
            $success=(Test-Path -LiteralPath $result -PathType Leaf) -and [IO.File]::ReadAllText($result).Trim() -eq '0'
        }finally{
            if(!$success){
                Set-Service -Name PNT -StartupType Disabled
                if((Get-Service -Name PNT).Status -ne 'Stopped'){Stop-Service -Name PNT}
            }
        }
        if(!$success){exit 1}
        '@
        $run=$run.Replace('@ID@',$id).Replace('@DIGEST@',$archiveHash)
        [IO.File]::WriteAllText($runner,$run,[Text.UTF8Encoding]::new($true))
        $shell=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $args='-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "'+$runner+'"'
        $action=New-ScheduledTaskAction -Execute $shell -Argument $args
        $owner=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::FromMinutes(40)) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        Register-ScheduledTask -TaskName $task -Action $action -Principal $owner -Settings $settings | Out-Null
        Stamp started
        Start-ScheduledTask -TaskName $task
        Write-Output 'PNT-COLD:operating'
        """;

    const string WindowsInspect = """
        Lock-Stage
        Assert-Stage frozen
        Assert-Stage started
        Report
        """;

    const string WindowsCleanup = """
        Lock-Stage
        Assert-Stage started
        $scheduler=Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
        if((Report) -ne 'PNT-COLD:success' -or $scheduler.State -in @('Running','Queued')){throw 'Only a confirmed terminal installation can be cleaned up.'}
        if($scheduler){Unregister-ScheduledTask -TaskName $task -Confirm:$false}
        $install=Join-Path $stage 'install'
        $deploy=Join-Path $install 'deploy'
        if(Test-Path -LiteralPath $install){
            Assert-Directory $install
            if(Test-Path -LiteralPath $deploy){
                Assert-Directory $deploy
                foreach($file in @('pnt.ps1','access.ps1','operation-ui.ps1')){
                    $path=Join-Path $deploy $file
                    if(Test-Path -LiteralPath $path -PathType Leaf){Remove-Item -LiteralPath $path -Force}
                }
                if(!(Get-ChildItem -LiteralPath $deploy -Force)){Remove-Item -LiteralPath $deploy -Force}
            }
            if(!(Get-ChildItem -LiteralPath $install -Force)){Remove-Item -LiteralPath $install -Force}
        }
        foreach($file in @('release.zip','assignment.json','install.ps1')){
            $path=Join-Path $stage $file
            if(Test-Path -LiteralPath $path -PathType Leaf){Remove-Item -LiteralPath $path -Force}
        }
        """;
}
