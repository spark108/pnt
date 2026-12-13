$ErrorActionPreference='Stop'
$installer=[IO.File]::ReadAllText((Join-Path $PSScriptRoot '../../deploy/pnt.ps1'))
$installer=$installer.Replace('$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)','$true')
$installer=$installer.Replace('pnt.exe','pnt-test.ps1')
$installer=[regex]::Replace($installer,'(?m)^\s+Assert-PntColdExecutable \(Join-Path \$kit.*$','')

function Get-Service([string]$Name){
    if($Name -ne 'PNT'){throw 'Unexpected service name.'}
    [pscustomobject]@{Status=[IO.File]::ReadAllText($env:PNT_COLD_FIXTURE_STATUS);StartType='Automatic'}
}
function Start-Service([string]$Name){
    if($Name -ne 'PNT'){throw 'Unexpected service name.'}
    [IO.File]::AppendAllText($env:PNT_COLD_FIXTURE_TRACE,"start`n")
    [IO.File]::WriteAllText($env:PNT_COLD_FIXTURE_STATUS,'Running')
}
function Stop-Service([string]$Name){
    if($Name -ne 'PNT'){throw 'Unexpected service name.'}
    [IO.File]::AppendAllText($env:PNT_COLD_FIXTURE_TRACE,"stop`n")
    [IO.File]::WriteAllText($env:PNT_COLD_FIXTURE_STATUS,'Stopped')
}
function Start-Sleep {}

$candidate=@'
[IO.File]::AppendAllText($env:PNT_COLD_FIXTURE_TRACE,(($args -join ' ')+"`n"))
switch($args[0]){
    '_prepare-access' {exit 0}
    '_prepare-windows-runtime' {
        if($args[2] -eq '--offline'){exit 11}
        exit 12
    }
    '_coordinator-bootstrap' {
        switch($args[1]){
            'import' {
                if($args[2] -ne ('b'*40) -or [IO.File]::ReadAllText($args[3]) -ne 'assignment'){exit 7}
                if($env:PNT_COLD_FIXTURE_FAILURE -eq 'import'){exit 8}
                'prepared'
                exit 0
            }
            'verify' {
                if($args[2] -ne ('b'*40) -or $env:PNT_COLD_FIXTURE_FAILURE -eq 'verify'){exit 9}
                exit 0
            }
        }
    }
}
exit 10
'@
$testRoot=[IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$originalProgramData=$env:ProgramData
$originalCoordinated=$env:PNT_COORDINATED_UPDATE
foreach($failure in @('none','running','digest','import','verify','runtime')){
    $fixture=Join-Path $testRoot ('pnt-windows-cold-'+[guid]::NewGuid().ToString('N'))
    try{
        $env:ProgramData=Join-Path $fixture 'program-data'
        $env:PNT_COORDINATED_UPDATE=if($failure -eq 'runtime'){'1'}else{'0'}
        $env:PNT_COLD_FIXTURE_TRACE=Join-Path $fixture 'trace'
        $env:PNT_COLD_FIXTURE_STATUS=Join-Path $fixture 'status'
        $env:PNT_COLD_FIXTURE_FAILURE=$failure
        $installed=Join-Path $env:ProgramData 'PNT'
        $deploy=Join-Path $fixture 'source\deploy'
        $pack=Join-Path $fixture 'kit'
        New-Item -ItemType Directory -Force -Path $deploy,(Join-Path $pack 'deploy'),(Join-Path $installed 'app') | Out-Null
        [IO.File]::WriteAllText($env:PNT_COLD_FIXTURE_TRACE,'')
        [IO.File]::WriteAllText($env:PNT_COLD_FIXTURE_STATUS,$(if($failure -eq 'running'){'Running'}else{'Stopped'}))
        [IO.File]::WriteAllText((Join-Path $deploy 'pnt.ps1'),$installer,[Text.UTF8Encoding]::new($true))
        [IO.File]::WriteAllText((Join-Path $deploy 'access.ps1'),"function Repair-PntAccess {}`nfunction Set-PntDirectoryAcl {New-Item -ItemType Directory -Force -Path `$args[1] | Out-Null}")
        [IO.File]::WriteAllText((Join-Path $pack 'pnt-test.ps1'),$candidate)
        [IO.File]::WriteAllText((Join-Path $pack 'revision'),('b'*40))
        foreach($relative in @('pnt.bat','deploy/pnt.ps1','deploy/access.ps1','deploy/operation-ui.ps1')){
            [IO.File]::WriteAllText((Join-Path $pack $relative),'deployment')
        }
        $original=Join-Path $installed 'app\pnt-test.ps1'
        [IO.File]::WriteAllText($original,'exit 99')
        $package=Join-Path $fixture 'kit.zip'
        Compress-Archive -Path (Join-Path $pack '*') -DestinationPath $package
        $digest=if($failure -eq 'digest'){'0'*64}else{(Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash}
        $assignment=Join-Path $fixture 'coordinator config.json'
        [IO.File]::WriteAllText($assignment,'assignment')
        $options=@{Action='update';Worker=$true;Operation=('a'*32);LocalOnly=$true;ComponentPackage=$package;ComponentSha256=$digest}
        if($failure -ne 'runtime'){$options.CoordinatorConfig=$assignment}
        & (Join-Path $deploy 'pnt.ps1') @options | Out-Null
        $result=$LASTEXITCODE
        $events=[IO.File]::ReadAllLines($env:PNT_COLD_FIXTURE_TRACE)
        $backups=@(Get-ChildItem -LiteralPath $installed -Filter 'app-backup-*' -Directory)
        if($failure -eq 'none'){
            $import=@($events -like '_coordinator-bootstrap import *')
            if($result -ne 0 -or $import.Count -ne 1 -or [Array]::IndexOf($events,$import[0]) -ge [Array]::IndexOf($events,'start') -or
                [Array]::IndexOf($events,'start') -ge [Array]::IndexOf($events,('_coordinator-bootstrap verify '+('b'*40))) -or
                [Array]::IndexOf($events,'_cleanup-update-temp') -le [Array]::IndexOf($events,('_coordinator-bootstrap verify '+('b'*40))) -or $backups){
                throw 'Windows coordinator update did not import before launch and verify afterward.'
            }
        }elseif($failure -eq 'runtime'){
            if($result -eq 0 -or $events.Count -ne 1 -or $events[0] -notlike '_prepare-windows-runtime * --offline' -or
                [IO.File]::ReadAllText($original) -ne 'exit 99' -or $backups){
                throw 'Windows coordinator update must check local runtime before changing the installed application.'
            }
        }elseif($failure -in @('running','digest')){
            if($result -eq 0 -or $events -or [IO.File]::ReadAllText($original) -ne 'exit 99' -or $backups){
                throw "Windows coordinator update changed an installation that failed $failure verification."
            }
        }else{
            if($result -eq 0 -or $backups.Count -ne 1 -or [IO.File]::ReadAllText($env:PNT_COLD_FIXTURE_STATUS) -ne 'Stopped' -or
                [IO.File]::ReadAllText((Join-Path $backups[0].FullName 'pnt-test.ps1')) -ne 'exit 99' -or
                @($events -like '*rollback*').Count -gt 0 -or ($failure -eq 'import' -and $events -contains 'start') -or
                ($failure -eq 'verify' -and $events -notcontains 'stop')){
                throw "Windows coordinator update failed to preserve safe recovery after $failure."
            }
        }
    }finally{
        $env:ProgramData=$originalProgramData
        $env:PNT_COORDINATED_UPDATE=$originalCoordinated
        if([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($fixture)).TrimEnd('\') -eq $testRoot.TrimEnd('\')){
            Remove-Item -LiteralPath $fixture -Recurse -Force
        }
    }
}
Write-Output 'PASS: Windows coordinator update preconditions, verified package, import-before-start, health verification, and recovery.'
