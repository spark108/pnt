param([string]$AssemblyPath = (Join-Path $PSScriptRoot '../../../src/bin/Release/net10.0/pnt.dll'))

$ErrorActionPreference = 'Stop'
$assembly = [Reflection.Assembly]::LoadFrom((Resolve-Path -LiteralPath $AssemblyPath).Path)
$worker = $assembly.GetType('Pnt.Update.CoordinatorUpdateWorker', $true)
$storage = $assembly.GetType('Pnt.Storage.StorageDisk', $true)
$bindings = [Reflection.BindingFlags]'Static, NonPublic'

function Invoke-Worker([string]$Name, [object[]]$Arguments) {
    for ($index = 0; $index -lt $Arguments.Length; $index++) {
        if ($null -ne $Arguments[$index]) { $Arguments[$index] = $Arguments[$index].PSObject.BaseObject }
    }
    return $worker.GetMethod($Name, $bindings).Invoke($null, $Arguments)
}

function Assert-Check([bool]$Condition, [string]$Message) {
    if (!$Condition) { throw $Message }
}

function Assert-Invalid([scriptblock]$Check, [string]$Message) {
    try { & $Check | Out-Null }
    catch {
        if ($_.Exception.GetBaseException() -is [IO.InvalidDataException]) { return }
        throw
    }
    throw $Message
}

function Check-Archive([string]$Archive, [string]$Digest) {
    $verification = Invoke-Worker MatchesDigest @($Archive, $Digest, [Threading.CancellationToken]::None)
    return $verification.GetAwaiter().GetResult()
}

$directory = [IO.Directory]::CreateTempSubdirectory('pnt-handoff-files-')
try {
    $storage.GetMethod('ProtectDirectory', $bindings).Invoke($null, @($directory.FullName))
    Invoke-Worker VerifyPrivateDirectory @($directory.FullName)
    $script = Join-Path $directory.FullName 'worker-script'
    $archive = Join-Path $directory.FullName 'archive'
    $original = [Text.Encoding]::UTF8.GetBytes('original')
    $tampered = [Text.Encoding]::UTF8.GetBytes('modified')
    $source = [IO.MemoryStream]::new($original)
    function Check-Script {
        $source.Position = 0
        Invoke-Worker ReadScript @($source, $script, [long]$original.Length, $true)
    }
    [IO.File]::WriteAllBytes($script, $original)
    [IO.File]::WriteAllBytes($archive, $original)
    $digest = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    $stamp = [IO.File]::GetLastWriteTimeUtc($script)
    Check-Script
    Assert-Check ([IO.File]::GetLastWriteTimeUtc($script) -eq $stamp) 'Validating a script changed its contents.'
    Assert-Check (Check-Archive $archive $digest) 'The exact staged archive was rejected.'

    [IO.File]::WriteAllBytes($script, $tampered)
    [IO.File]::WriteAllBytes($archive, $tampered)
    Assert-Invalid { Check-Script } 'A staged script with different bytes was accepted.'
    Assert-Check ([IO.File]::ReadAllText($script) -eq 'modified') 'Verification silently repaired or altered the staged script.'
    Assert-Check (!(Check-Archive $archive $digest)) 'An archive with the wrong digest was accepted.'
    [IO.File]::Delete($script)
    [IO.File]::Delete($archive)
    Assert-Invalid { Check-Script } 'A missing staged script was accepted.'
    Assert-Check (!(Check-Archive $archive $digest)) 'A deleted archive was accepted.'
    Assert-Check (![IO.File]::Exists($script) -and ![IO.File]::Exists($archive)) 'Read-only checks recreated deleted staging.'

    $grant = [Guid]::NewGuid()
    Assert-Check ((Invoke-Worker HandoffAttemptCount @('pending', $null, 2)) -eq 2) 'Pending node lost verified retries.'
    Assert-Check ((Invoke-Worker HandoffAttemptCount @('updated', $grant, 2)) -eq 3) 'Successful third attempt was misclassified.'
    Assert-Check ((Invoke-Worker HandoffAttemptCount @('skipped', $grant, 3)) -eq 3) 'Exhausted retries were misclassified.'
    Assert-Invalid { Invoke-Worker HandoffAttemptCount @('updated', $null, 0) } 'Updated node accepted without a granted attempt.'
    Assert-Invalid { Invoke-Worker HandoffAttemptCount @('skipped', $grant, 2) } 'Skip accepted before bounded attempts were exhausted.'
    Assert-Invalid { Invoke-Worker HandoffAttemptCount @('running', $grant, 0) } 'Running grant allowed handoff.'
    Write-Output 'PASS: handoff file checks read physical artifacts, reject damage and missing files, and require a consistent attempt state.'
}
finally { $directory.Delete($true) }
