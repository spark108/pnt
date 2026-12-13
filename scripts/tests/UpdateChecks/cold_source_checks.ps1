param([string]$AssemblyPath = (Join-Path $PSScriptRoot '../../../src/bin/Release/net10.0/pnt.dll'))

$ErrorActionPreference = 'Stop'
$assembly = [Reflection.Assembly]::LoadFrom((Resolve-Path -LiteralPath $AssemblyPath).Path)
$release = $assembly.GetType('Pnt.Update.CoordinatorRelease', $true)
$methods = [Reflection.BindingFlags]'Static, NonPublic'
$retain = $release.GetMethod('RetainColdSource', $methods)
$checkout = $release.GetMethod('TryCheckoutRetainedSource', $methods)
$remove = $release.GetMethod('RemoveColdSource', $methods)
$token = [Threading.CancellationToken]::None

function Invoke-Git([string]$Directory, [string[]]$Arguments) {
    $output = & git -C $Directory @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Git fixture command failed: $Arguments" }
    return $output
}

$temporary = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd([IO.Path]::DirectorySeparatorChar)
$root = Join-Path $temporary ('pnt-retained-source-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
try {
    $operator = Join-Path $root 'operator-checkout'
    $transfer = Join-Path $root 'shallow-transfer.git'
    $data = Join-Path $root 'node-data'
    $work = Join-Path $root 'build-workspace'
    New-Item -ItemType Directory -Path $operator,$transfer,$data,$work | Out-Null
    Invoke-Git $operator @('init','--quiet','--template=','--object-format=sha1')
    Invoke-Git $operator @('-c','user.name=Fixture','-c','user.email=fixture@example.invalid',
        'commit','--quiet','--allow-empty','-m','baseline')
    $source = Join-Path $operator 'fixture.txt'
    [IO.File]::WriteAllText($source, 'committed release')
    Invoke-Git $operator @('add','fixture.txt')
    Invoke-Git $operator @('-c','user.name=Fixture','-c','user.email=fixture@example.invalid',
        'commit','--quiet','-m','release')
    $revision = [string](Invoke-Git $operator @('rev-parse','HEAD'))
    Invoke-Git $transfer @('init','--bare','--quiet','--template=','--object-format=sha1')
    Invoke-Git $transfer @('-c','protocol.file.allow=always','-c','fetch.unpackLimit=1','fetch','--quiet','--depth=1','--no-tags',
        '--',$operator,($revision + ':refs/heads/pnt-cold'))

    Invoke-Git $transfer @('config','core.hooksPath',(Join-Path $root 'untrusted-caller-hooks'))
    [IO.File]::WriteAllText($source, 'operator worktree modified independently')
    [IO.File]::WriteAllText((Join-Path $operator 'untracked.txt'), 'local only')
    $inputs = @([string]$data,[string]$revision,[string]$transfer,[Threading.CancellationToken]$token)
    $retain.Invoke($null, $inputs).GetAwaiter().GetResult() | Out-Null
    $retain.Invoke($null, $inputs).GetAwaiter().GetResult() | Out-Null
    $retained = Join-Path $data "storage/cold-sources/$revision"
    if ([IO.File]::ReadAllText((Join-Path $retained 'config')).Contains('untrusted-caller-hooks')) {
        throw 'The transferring Git configuration was retained.'
    }
    $result = $checkout.Invoke($null, @([string]$data,[string]$revision,[string]$work,[Threading.CancellationToken]$token)).GetAwaiter().GetResult()
    if (!$result -or (Invoke-Git $result @('rev-parse','HEAD')) -ne $revision -or
        [IO.File]::ReadAllText((Join-Path $result 'fixture.txt')) -ne 'committed release' -or
        (Test-Path -LiteralPath (Join-Path $result 'untracked.txt'))) {
        throw 'The retained pack did not reproduce the exact detached source tree.'
    }
    if ([IO.File]::ReadAllText($source) -ne 'operator worktree modified independently') {
        throw 'The operator checkout was changed.'
    }
    $wrong = '0' * 40
    $rejected = $false
    try { $retain.Invoke($null, @([string]$data,[string]$wrong,[string]$transfer,[Threading.CancellationToken]$token)).GetAwaiter().GetResult() | Out-Null }
    catch { $rejected = $true }
    if (!$rejected -or (Test-Path -LiteralPath (Join-Path $data "storage/cold-sources/$wrong"))) {
        throw 'An unrelated revision was published as retained source.'
    }
    [IO.File]::WriteAllText((Join-Path $retained 'refs/heads/pnt-cold'), $wrong + [char]10)
    $fallback = Join-Path $root 'fallback-workspace'
    New-Item -ItemType Directory -Path $fallback | Out-Null
    if ($checkout.Invoke($null, @([string]$data,[string]$revision,[string]$fallback,[Threading.CancellationToken]$token)).GetAwaiter().GetResult()) {
        throw 'A corrupt local source prevented selection of the network fallback.'
    }
    $remove.Invoke($null, @([string]$data,[string]$revision))
    $remove.Invoke($null, @([string]$data,[string]$revision))
    if (Test-Path -LiteralPath $retained) { throw 'The exact source repository was not cleaned up.' }
    Write-Output 'PASS: exact retained shallow Git source, no imported configuration, independent worktree, safe fallback and cleanup.'
}
finally {
    if ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($root)) -eq $temporary) {
        Remove-Item -LiteralPath $root -Recurse -Force
    }
}
