param([string]$AssemblyPath = (Join-Path $PSScriptRoot '../../../src/bin/Release/net10.0/pnt.dll'))

$ErrorActionPreference = 'Stop'
$assembly = [Reflection.Assembly]::LoadFrom((Resolve-Path -LiteralPath $AssemblyPath).Path)
$options = [Text.Json.JsonSerializerOptions]::new([Text.Json.JsonSerializerDefaults]::Web)
$methods = [Reflection.BindingFlags]'Static, NonPublic'
$revision = [Guid]::NewGuid()
$nextAuthority = [Guid]::NewGuid()
$operation = [Guid]::NewGuid()
$release = '4' * 40
$digest = '5' * 64
$checkpoint = '6' * 64
$old = 'a' * 16
$successor = 'b' * 16
$peer = 'c' * 16
$cluster = 'd' * 32

function Read-Model([string]$Name, [hashtable]$Fields, [string]$Namespace = 'Pnt.Update') {
    $type = $assembly.GetType("$Namespace.$Name", $true)
    return ,([Text.Json.JsonSerializer]::Deserialize(($Fields | ConvertTo-Json -Depth 12 -Compress), $type, $options))
}
function Call-Model([string]$Name, [string]$Method, [object[]]$Arguments) {
    $type = $assembly.GetType("Pnt.Update.$Name", $true)
    $overload = @($type.GetMethods($methods) | Where-Object {
        $_.Name -eq $Method -and $_.GetParameters().Length -eq $Arguments.Length
    })
    if ($overload.Count -ne 1) { throw "Expected one method overload for $Name.$Method." }
    return ,($overload[0].Invoke($null, $Arguments))
}
function Assert-Check([bool]$Condition, [string]$Description) {
    if (!$Condition) { throw $Description }
}

$members = @($successor, $peer, $old | ForEach-Object {
    @{ node = $_; target = 'linux-x64-debian13'; sha256 = $digest; auditReady = $true; staged = $true }
})
$plan = Read-Model CoordinatorRolloutPlan @{
    id = $operation; revision = $revision; release = $release; version = 4; phase = 'installing'; members = $members
}
$request = Read-Model CoordinatorUpdateOperation @{
    id = $operation; requestedBy = $peer; revision = $revision; created = 123; phase = 'requested'
}
$authority = Read-Model SignedCoordinatorConfiguration @{
    configuration = @{ cluster = $cluster; revision = $nextAuthority; coordinator = $successor; mode = 'ready' }
    authority = @{ rollout = @{ operation = $operation; operationRevision = $revision; checkpointDigest = $checkpoint } }
} -Namespace 'Pnt.Cluster'
Assert-Check (Call-Model CoordinatorRolloutState CanHandoff @($plan)) 'A prepared plan between attempts was rejected.'
$moved = Call-Model CoordinatorRolloutState RebindAuthority @($plan, $nextAuthority, [string]$old)
Assert-Check ($moved.Revision -eq $revision -and $moved.AuthorityRevision -eq $nextAuthority -and
    $moved.PreviousCoordinator -ceq $old -and $moved.Version -eq $plan.Version + 1) 'Handoff changed the base rollout identity.'
Assert-Check (Call-Model CoordinatorRolloutState BoundToAuthority @($moved, $authority)) 'Imported plan was not bound to the successor.'
Assert-Check (Call-Model CoordinatorRolloutRuntime CanRun @($request, $authority, $moved)) 'Successor could not resume original request.'
Assert-Check (!(Call-Model CoordinatorRolloutRuntime CanRun @($request, $authority, $plan))) 'Unimported old plan ran on a successor.'
Assert-Check (!(Call-Model CoordinatorUpdateState HandoffImported @($authority, $null, $null))) 'Naked authority marker allowed a new request.'
Assert-Check (Call-Model CoordinatorUpdateState HandoffImported @($authority, $request, $moved)) 'Committed imported state was not recognized.'

$running = Call-Model CoordinatorRolloutState GrantNext @($moved, [string]$successor)
$entry = $running.Members | Where-Object Status -eq 'running'
Assert-Check ($entry.Node -ceq $old) 'Former coordinator did not get the next available install grant.'
Assert-Check (!(Call-Model CoordinatorRolloutState CanHandoff @($running))) 'An unresolved install grant allowed handoff.'
$failed = Call-Model CoordinatorRolloutState RecordFailure @($running, [string]$entry.Node, [Guid]$entry.Grant, 'fixture safe failure')
$retry = Call-Model CoordinatorRolloutState GrantNext @($failed, [string]$successor)
$entry = $retry.Members | Where-Object Status -eq 'running'
Assert-Check ($entry.Node -ceq $old -and $entry.FailedAttempts -eq 1) 'The former coordinator lost its retry state.'
$done = Call-Model CoordinatorRolloutState RecordSuccess @($retry, [string]$entry.Node, [Guid]$entry.Grant)
$running = Call-Model CoordinatorRolloutState GrantNext @($done, [string]$successor)
$entry = $running.Members | Where-Object Status -eq 'running'
Assert-Check ($entry.Node -ceq $peer) 'Pending nodes lost their order or the new coordinator no longer waits.'
$done = Call-Model CoordinatorRolloutState RecordSuccess @($running, [string]$entry.Node, [Guid]$entry.Grant)
$running = Call-Model CoordinatorRolloutState GrantNext @($done, [string]$successor)
Assert-Check (($running.Members | Where-Object Status -eq 'running').Node -ceq $successor) 'Successor was not the final pending installer.'

$commandFields = @{
    nonce = [Guid]::NewGuid(); cluster = $cluster; revision = $revision; coordinator = $old; node = $peer
    operation = $operation; generation = 123; verb = 'check'; release = $release; target = 'linux-x64-debian13'; digest = $digest
}
$command = Read-Model CoordinatorRolloutCommand $commandFields
$wire = [Text.Json.JsonSerializer]::Serialize($command, $command.GetType(), $options)
Assert-Check ($wire -notmatch 'authorityRevision') 'Legacy signed command unexpectedly gained a new field.'
Assert-Check (!(Call-Model CoordinatorRolloutRuntime MatchesAuthority @($authority, $command))) 'Former signer retained command authority.'
$commandFields.authorityRevision = $nextAuthority
$commandFields.coordinator = $successor
$command = Read-Model CoordinatorRolloutCommand $commandFields
Assert-Check (Call-Model CoordinatorRolloutRuntime MatchesAuthority @($authority, $command)) 'Successor could not authenticate the original lease.'
$commandFields.operation = [Guid]::NewGuid()
$forged = Read-Model CoordinatorRolloutCommand $commandFields
Assert-Check (!(Call-Model CoordinatorRolloutRuntime MatchesAuthority @($authority, $forged))) 'The authority marker allowed a different old plan.'
$commandFields.revision = $nextAuthority
$commandFields.Remove('authorityRevision')
$fresh = Read-Model CoordinatorRolloutCommand $commandFields
Assert-Check (Call-Model CoordinatorRolloutRuntime MatchesAuthority @($authority, $fresh)) 'Historical handoff marker prevented an ordinary new update.'
Write-Output 'PASS: immutable rollout lease, successor fence, command authority validation, and resumed install order.'
