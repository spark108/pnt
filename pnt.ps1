param(
    [ValidateSet('install','update','repair','start','stop','restart','status')][string]$Action='status',
    [switch]$Worker,
    [string]$Operation,
    [string]$EventId,
    [string]$ComponentPackage,
    [string]$ComponentSha256,
    [switch]$SourcesReady,
    [IO.FileStream]$UpdateLock,
    [switch]$LocalOnly,
    [ValidateNotNullOrEmpty()][string]$CoordinatorConfig
)
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$OutputEncoding=[Console]::OutputEncoding
$env:DOTNET_CLI_UI_LANGUAGE='en'
$root=Join-Path $env:ProgramData 'PNT'
$app=Join-Path $root 'app'
$config=Join-Path $root 'config'
$sourceFile=Join-Path $config 'source-dir'
function Source-Script([string]$Directory,[string]$Relative){
    $name=if($Relative -eq 'deploy/pnt.ps1'){'pnt.ps1'}else{Join-Path 'scripts' $Relative}
    $candidate=Join-Path $Directory $name
    if(Test-Path -LiteralPath $candidate -PathType Leaf){return $candidate}
    return (Join-Path $Directory $Relative)
}
function Source-Project([string]$Directory){
    $project=Join-Path $Directory 'src/pnt.csproj'
    if(Test-Path -LiteralPath $project -PathType Leaf){return $project}
    return (Join-Path $Directory 'pnt.csproj')
}
$scriptRoot=if(Test-Path -LiteralPath (Source-Project $PSScriptRoot) -PathType Leaf){
    $PSScriptRoot
}else{
    Split-Path $PSScriptRoot -Parent
}
$source=$scriptRoot
if(-not $SourcesReady -and (Test-Path $sourceFile)){$source=[IO.File]::ReadAllText($sourceFile).Trim()}
$exe=Join-Path $app 'pnt.exe'
$repository='https://github.com/spark108/pnt.git'
function Native([string]$File,[string[]]$Arguments){
    # Windows PowerShell treats native stderr as ErrorRecord, even for successful Git commands.
    $previous=$ErrorActionPreference
    try{$ErrorActionPreference='Continue';& $File @Arguments 2>&1 | ForEach-Object {[Console]::Out.WriteLine($_.ToString())};$code=$LASTEXITCODE}
    finally{$ErrorActionPreference=$previous}
    if($code -ne 0){throw "$File failed with exit code $code"}
}
function Cluster-Available {
    $previous=$ErrorActionPreference
    try{$ErrorActionPreference='Continue';& $exe node status --require-cluster *> $null;return ($LASTEXITCODE -eq 0)}
    finally{$ErrorActionPreference=$previous}
}
function Clear-UpdateMaintenance {
    try{Native $exe -Arguments @('node','maintenance','done');return $true}
    catch{Write-Warning ('Could not clear PNT update status: '+$_.Exception.Message);return $false}
}
function Assert-PntColdServiceStopped {
    $service=Get-Service -Name PNT -ErrorAction Stop
    if($service.Status -ne 'Stopped'){
        throw 'Stop the installed PNT service before the coordinator update.'
    }
    if($service.StartType -eq 'Disabled'){throw 'The PNT service must allow a manual start after the coordinator update.'}
}
function Assert-PntColdExecutable([string]$Path,[string]$Revision,[string]$Runtime){
    $product=[Diagnostics.FileVersionInfo]::GetVersionInfo($Path).ProductVersion
    if(!$product -or !$product.EndsWith("+$Revision",[StringComparison]::Ordinal)){
        throw 'The PNT executable does not match the coordinator update SHA.'
    }
    $reader=[IO.BinaryReader]::new([IO.File]::OpenRead($Path))
    try {
        $reader.BaseStream.Position=0x3c
        $reader.BaseStream.Position=$reader.ReadUInt32()
        $machine=if($Runtime -eq 'win-arm64'){0xaa64}else{0x8664}
        if($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne $machine){
            throw 'The PNT executable does not match the Windows architecture.'
        }
    }finally{$reader.Dispose()}
}
function Save-PntDeployment([string]$Kit){
    $deployment=Join-Path $root 'deployment'
    New-Item -ItemType Directory -Force $deployment,(Join-Path $deployment 'deploy') | Out-Null
    foreach($relative in @('pnt.bat','deploy/pnt.ps1','deploy/access.ps1','deploy/operation-ui.ps1')){
        Copy-Item -LiteralPath (Join-Path $Kit $relative) -Destination (Join-Path $deployment $relative) -Force
    }
    return $deployment
}
function Begin-Stage([string]$Message,[int]$Percent){
    [IO.File]::WriteAllText($state,"$Percent`n$Message`n",[Text.UTF8Encoding]::new($false))
    Write-Output ("--- $Message ---")
}
function Stage([string]$Message){Write-Output ("OK: $Message");[IO.File]::AppendAllText($progress,"✓ $Message`n",[Text.UTF8Encoding]::new($false))}
function Ensure-Git([string]$Workspace){
    if(Get-Command git -ErrorAction SilentlyContinue){return}
    $release=Invoke-RestMethod 'https://api.github.com/repos/git-for-windows/git/releases/latest'
    $asset=$release.assets | Where-Object name -Match '^MinGit-.*-64-bit.zip$' | Select-Object -First 1
    if(-not $asset){throw 'Cannot find MinGit x64 asset.'}
    $archive=Join-Path $Workspace 'git.zip';Invoke-WebRequest -UseBasicParsing $asset.browser_download_url -OutFile $archive
    Expand-Archive $archive -DestinationPath (Join-Path $tools 'git') -Force
}
function Move-Managed([string]$From,[string]$To){
    $base=[IO.Path]::GetFullPath($root).TrimEnd('\')+'\'
    $fromPath=[IO.Path]::GetFullPath($From);$toPath=[IO.Path]::GetFullPath($To)
    if(-not $fromPath.StartsWith($base,[StringComparison]::OrdinalIgnoreCase) -or -not $toPath.StartsWith($base,[StringComparison]::OrdinalIgnoreCase)){throw 'Refusing move outside PNT directories.'}
    Move-Item -LiteralPath $fromPath -Destination $toPath
}
function Remove-Managed([string]$Path){
    if(-not $Path -or -not (Test-Path -LiteralPath $Path)){return}
    $resolved=[IO.Path]::GetFullPath($Path);$base=[IO.Path]::GetFullPath($root).TrimEnd('\')
    $name=Split-Path $resolved -Leaf
    if((Split-Path $resolved -Parent) -ne $base -or $name -notmatch '^(build|app-backup|app-failed)-[a-f0-9]{32}$'){
        throw 'Refusing cleanup outside the current PNT update directories.'
    }
    if((Get-Item -LiteralPath $resolved -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){return}
    Remove-Item -LiteralPath $resolved -Recurse -Force -ErrorAction SilentlyContinue
    if(-not (Test-Path -LiteralPath $resolved)){return}
    # The CLI that launched the installer may still have the previous executable open.
    $retry=@'
$root=Join-Path $env:ProgramData 'PNT'
$name='PNT_MANAGED_NAME'
if($name -notmatch '^(build|app-backup|app-failed)-[a-f0-9]{32}$'){exit 1}
$candidate=[IO.Path]::GetFullPath((Join-Path $root $name))
if((Split-Path $candidate -Parent) -ne [IO.Path]::GetFullPath($root)){exit 1}
for($attempt=0;$attempt -lt 24;$attempt++){
    $item=Get-Item -LiteralPath $candidate -Force -ErrorAction SilentlyContinue
    if(-not $item){exit 0}
    if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){exit 1}
    Remove-Item -LiteralPath $candidate -Recurse -Force -ErrorAction SilentlyContinue
    if(-not (Test-Path -LiteralPath $candidate)){exit 0}
    Start-Sleep -Seconds 5
}
exit 1
'@
    $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($retry.Replace('PNT_MANAGED_NAME',$name)))
    try{Start-Process powershell.exe -WindowStyle Hidden -ArgumentList @('-NoProfile','-EncodedCommand',$encoded) -ErrorAction Stop}
    catch{Write-Output ('Deferred cleanup could not be started: '+$_.Exception.Message)}
}
try {
    $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    $authorized=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if(-not $authorized){
        try{$groupSid=([Security.Principal.NTAccount]::new([Environment]::MachineName,'PNTAdmin')).Translate([Security.Principal.SecurityIdentifier]);$authorized=$principal.IsInRole($groupSid)}catch{}
    }
    if(-not $authorized){throw 'Only Administrator or members of PNTAdmin may use PNT.'}
    if($Action -eq 'status'){
        $service=Get-Service PNT -ErrorAction SilentlyContinue
        if($service){$service | Format-Table Name,Status,StartType}else{Write-Output 'PNT service is not installed.'}
        $recent=Get-ChildItem (Join-Path $root 'operations') -Filter '*.progress' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if($recent){Get-Content -LiteralPath $recent.FullName -Encoding UTF8};exit 0
    }
    if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run from an Administrator terminal.'}
    $cold=[bool]$CoordinatorConfig
    $coordinated=$env:PNT_COORDINATED_UPDATE -eq '1'
    if($coordinated -and ($Action -ne 'update' -or !$LocalOnly -or !$ComponentPackage -or $cold -or $EventId -or $SourcesReady)){
        throw 'The coordinated update requires a staged package.'
    }
    if($cold -and ($Action -ne 'update' -or !$LocalOnly -or !$ComponentPackage -or $EventId -or $SourcesReady)){
        throw 'CoordinatorConfig requires a local-only update with a release package and its SHA-256.'
    }
    . (Source-Script $scriptRoot 'deploy/access.ps1')
    if($Action -eq 'repair'){
        Repair-PntAccess -DataPath (Join-Path $root 'data')
        Write-Output 'PNT data permissions repaired. Database and certificates preserved. Run pnt.bat update status to check the cluster.'
        exit 0
    }
    if($Action -in @('start','stop','restart')){
        switch($Action){start{Start-Service PNT}stop{Stop-Service PNT}restart{Restart-Service PNT}};exit 0
    }
    if($LocalOnly -and ($Action -ne 'update' -or $EventId)){throw 'LocalOnly is for a manual update without a cluster event.'}
    if($LocalOnly -and $ComponentPackage -and $ComponentSha256 -notmatch '^[0-9a-fA-F]{64}$'){
        throw 'A local update package requires its SHA-256 digest.'
    }
    if($cold){
        Assert-PntColdServiceStopped
        $CoordinatorConfig=(Resolve-Path -LiteralPath $CoordinatorConfig).Path
        if(!(Test-Path -LiteralPath $CoordinatorConfig -PathType Leaf)){throw 'Specify a coordinator configuration file.'}
    }
    $operations=Join-Path $root 'operations';New-Item -ItemType Directory -Force $operations | Out-Null
    if(-not $Worker){
        $Operation=[guid]::NewGuid().ToString('N')
        $arguments="-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Action $Action -Worker -Operation $Operation"
        if($LocalOnly){$arguments+=' -LocalOnly'}
        if($EventId){if($EventId -notmatch '^[0-9a-fA-F]{32}$'){throw 'Invalid update event'};$arguments+=" -EventId $EventId"}
        if($ComponentPackage){
            if($Action -ne 'install' -and !$LocalOnly){throw 'A local package requires install or a local-only update.'}
            $packagePath=(Resolve-Path -LiteralPath $ComponentPackage).Path
            $arguments+=" -ComponentPackage `"$packagePath`""
            if($LocalOnly){$arguments+=" -ComponentSha256 $ComponentSha256"}
        }
        if($cold){$arguments+=" -CoordinatorConfig `"$CoordinatorConfig`""}
        $child=Start-Process powershell.exe -ArgumentList $arguments -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $operations "$Operation.log") -RedirectStandardError (Join-Path $operations "$Operation.err")
        Write-Output "Background operation: $Action"
        . (Source-Script $scriptRoot 'deploy/operation-ui.ps1')
        $code=Watch-PntOperation -Directory $operations -Operation $Operation -Process $child -Action $Action
        Write-Output ("PNT operation result: $code")
        exit $code
    }
    if($Operation -notmatch '^[0-9a-fA-F]{32}$'){throw 'Invalid operation ID'}
    $progress=Join-Path $operations "$Operation.progress";$result=Join-Path $operations "$Operation.result"
    $state=Join-Path $operations "$Operation.stage"
    $lock=$null;$temp=$null;$backup=$null;$failed=$null;$stopped=$false;$maintenancePending=$false;$success=$false;$createdService=$false;$installedApp=$false
    $bootstrapState='unprepared';$coldStartAttempted=$false;$keepBackup=$false
    try{
        if($SourcesReady){
            if($Action -ne 'update' -or -not $UpdateLock -or $UpdateLock.Name -ne (Join-Path $root 'maintenance.lock')){throw 'Invalid update handoff.'}
            $lock=$UpdateLock
        }else{$lock=[IO.File]::Open((Join-Path $root 'maintenance.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)}
        if($Action -eq 'install' -and (Test-Path $exe)){throw 'PNT is installed; use update.'}
        if($Action -eq 'update' -and -not (Test-Path $exe)){throw 'Install PNT first.'}
        [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
        $tools=Join-Path $root 'tools';New-Item -ItemType Directory -Force $tools | Out-Null
        $env:PATH=(Join-Path $tools 'git\cmd')+';'+(Join-Path $tools 'dotnet')+';'+$env:PATH
        $temp=Join-Path $root ('build-'+[guid]::NewGuid().ToString('N'));New-Item -ItemType Directory $temp | Out-Null
        $architecture=if($env:PROCESSOR_ARCHITEW6432){$env:PROCESSOR_ARCHITEW6432}else{$env:PROCESSOR_ARCHITECTURE}
        $rid=if($architecture -eq 'ARM64'){'win-arm64'}else{'win-x64'}
        $build=Join-Path $temp 'publish'
        $kit=$null;$releaseRevision=$null;$cachedArchive=$null
        if($ComponentPackage -and ($Action -eq 'install' -or $LocalOnly)){
            $cachedArchive=(Resolve-Path -LiteralPath $ComponentPackage).Path
            if($cold){
                $transfer=Join-Path $temp 'transfer'
                Set-PntDirectoryAcl -DataPath $transfer -GroupSid 'S-1-5-32-544'
                Copy-Item -LiteralPath $cachedArchive -Destination (Join-Path $transfer 'release.zip')
                Copy-Item -LiteralPath $CoordinatorConfig -Destination (Join-Path $transfer 'coordinator.json')
                $cachedArchive=Join-Path $transfer 'release.zip'
                $CoordinatorConfig=Join-Path $transfer 'coordinator.json'
            }
            if($LocalOnly -and (Get-FileHash -LiteralPath $cachedArchive -Algorithm SHA256).Hash -ne $ComponentSha256){
                throw 'The local update package SHA-256 does not match.'
            }
        }
        if($Action -eq 'update' -and -not $SourcesReady -and -not $LocalOnly){
            Begin-Stage 'Looking up the release in PNT' 0
            $archive=Join-Path $temp 'release.zip'
            $fetch=@('cache','release-get','announced',$rid,$archive)
            if($EventId){$fetch+=$EventId}
            $previous=$ErrorActionPreference
            try{$ErrorActionPreference='Continue';& $exe @fetch;$found=$LASTEXITCODE -eq 0}
            finally{$ErrorActionPreference=$previous}
            if($found){$cachedArchive=$archive}
            elseif($EventId){throw 'The rollout kit is unavailable in PNT Storage. The installed version has been kept.'}
        }
        if($cachedArchive){
            Begin-Stage 'Staging the cached PNT release' 5
            $kit=Join-Path $temp 'kit';Expand-Archive -LiteralPath $cachedArchive -DestinationPath $kit
            $releaseRevision=[IO.File]::ReadAllText((Join-Path $kit 'revision')).Trim()
            if($releaseRevision -notmatch '^[a-f0-9]{40}$' -or !(Test-Path -LiteralPath (Join-Path $kit 'pnt.exe') -PathType Leaf)){
                throw 'Incomplete Windows PNT release kit.'
            }
            if($EventId){
                $expected=& $exe cache release-version $EventId
                if($LASTEXITCODE -ne 0 -or $releaseRevision -ne $expected){throw 'Kit revision differs from the update announcement.'}
            }
            if($cold){
                foreach($relative in @('pnt.bat','deploy/pnt.ps1','deploy/access.ps1','deploy/operation-ui.ps1')){
                    if(!(Test-Path -LiteralPath (Join-Path $kit $relative) -PathType Leaf)){throw 'Incomplete Windows PNT release kit.'}
                }
                Assert-PntColdExecutable (Join-Path $kit 'pnt.exe') $releaseRevision $rid
            }
            New-Item -ItemType Directory $build | Out-Null
            Copy-Item -LiteralPath (Join-Path $kit 'pnt.exe') -Destination $build
            Stage 'PNT release staged from the cache'
        }else{
            if(-not $SourcesReady){Begin-Stage 'Preparing Git' 5}
            Ensure-Git $temp
        }
        if($Action -eq 'update' -and -not $SourcesReady -and -not $kit){
            Begin-Stage 'Updating sources from GitHub' 5
            if(-not (Test-Path (Join-Path $source '.git'))){
                $source=Join-Path $root 'source'
                if(-not (Test-Path (Join-Path $source '.git'))){Native git -Arguments @('clone',$repository,$source)}
            }
            Native git -Arguments @('-C',$source,'remote','set-url','origin',$repository)
            $branch=& git -C $source symbolic-ref --short HEAD;if($LASTEXITCODE -ne 0){throw 'A source branch is required.'}
            $env:GIT_TERMINAL_PROMPT='0'
            $expected=$null
            if($EventId){
                $previous=$ErrorActionPreference
                try{$ErrorActionPreference='Continue';$expected=& $exe cache release-version $EventId 2>$null}
                finally{$ErrorActionPreference=$previous}
            }
            if($expected -match '^[a-f0-9]{40}$'){
                Native git -Arguments @('-C',$source,'fetch','origin',$expected)
                Native git -Arguments @('-C',$source,'merge','--ff-only',$expected)
                if((& git -C $source rev-parse HEAD) -ne $expected){throw 'Source revision differs from the update announcement.'}
            }else{Native git -Arguments @('-C',$source,'pull','--ff-only','origin',$branch)}
            Stage 'Sources updated from GitHub'
            & (Source-Script $source 'deploy/pnt.ps1') -Action update -Worker -Operation $Operation -EventId $EventId -SourcesReady -UpdateLock $lock -LocalOnly:$LocalOnly
            if(-not (Test-Path $result)){throw 'Updated worker exited without a result.'}
            $code=[int]([IO.File]::ReadAllText($result));$success=($code -eq 0);exit $code
        }
        if($Action -eq 'update'){
            Begin-Stage 'Repairing data permissions' 15
            Repair-PntAccess -DataPath (Join-Path $root 'data');Stage 'Data permissions repaired'
            if(!$cold -and (Cluster-Available)){
                Begin-Stage 'Announcing maintenance' 20
                $maintenancePending=$true
                try{Native $exe -Arguments @('node','maintenance','start');Stage 'Update status announced';Start-Sleep 8}
                catch{Write-Output ('Update announcement unavailable: '+$_.Exception.Message)}
            }
        }
        if(-not $kit){
            Begin-Stage 'Installing Git and .NET dependencies' 30
            $sdks=if(Get-Command dotnet -ErrorAction SilentlyContinue){& dotnet --list-sdks}else{''}
            if(-not ($sdks | Select-String '^10\.')){
                $installer=Join-Path $temp 'dotnet-install.ps1';Invoke-WebRequest -UseBasicParsing 'https://dot.net/v1/dotnet-install.ps1' -OutFile $installer
                & $installer -Channel '10.0' -InstallDir (Join-Path $tools 'dotnet') -NoPath
                if(-not ((& dotnet --list-sdks) | Select-String '^10\.')){throw '.NET 10 SDK installation failed.'}
            }
            Stage 'Git and .NET dependencies ready'
            if($Action -eq 'install' -and -not (Test-Path (Join-Path $source '.git'))){
                Begin-Stage 'Cloning sources from GitHub' 45
                $source=Join-Path $root 'source'
                if(-not (Test-Path $source)){Native git -Arguments @('clone',$repository,$source)}
                elseif(-not (Test-Path (Join-Path $source '.git'))){throw 'The PNT source directory exists but is not a Git checkout.'}
            }
            $project=Source-Project $source
            if(-not (Test-Path -LiteralPath $project -PathType Leaf)){throw 'Run install from the source checkout.'}
            Begin-Stage 'Building PNT' 55
            $shellExtension=Join-Path $temp 'pnt-storage-properties.dll'
            & (Source-Script $source 'deploy/build-windows-properties.ps1') -Runtime $rid -Output $shellExtension
            Native dotnet -Arguments @('publish',$project,'-c','Release','-r',$rid,'--self-contained','true','-p:PublishSingleFile=true','-p:PntWithWinFsp=true',"-p:PntWindowsProperties=$shellExtension",'-o',$build);Stage 'Binary built'
            $releaseRevision=& git -C $source rev-parse HEAD
        }
        # Previously published packages also serve as recovery packages for older nodes.
        $kitWorker=if($kit){Join-Path $kit 'deploy\pnt.ps1'}else{$null}
        if($coordinated -or (-not $kit) -or ($kitWorker -and (Test-Path -LiteralPath $kitWorker) -and
            (Select-String -LiteralPath $kitWorker -SimpleMatch "'_prepare-windows-runtime'" -Quiet))){
            Begin-Stage 'Preparing WinFsp and TAP-Windows6' 64
            $runtimeArguments=@('_prepare-windows-runtime',$temp)
            if($coordinated){$runtimeArguments+='--offline'}
            Native (Join-Path $build 'pnt.exe') -Arguments $runtimeArguments
            Stage 'Windows drivers ready'
        }
        if($cold){Assert-PntColdServiceStopped}
        elseif($Action -eq 'update'){
            Begin-Stage 'Stopping Windows service' 70
            $service=Get-Service PNT -ErrorAction SilentlyContinue
            if($service -and $service.Status -ne 'Stopped'){Stop-Service PNT -ErrorAction Stop;$stopped=$true}
            Stage 'Service stopped'
        }
        Begin-Stage 'Installing binary and configuring permissions' 80
        $data=Join-Path $root 'data';New-Item -ItemType Directory -Force $data,$config,(Join-Path $root 'bin') | Out-Null
        Repair-PntAccess -DataPath $data
        if(Test-Path $app){$backup=Join-Path $root ('app-backup-'+$Operation);Move-Managed $app $backup}
        Move-Managed $build $app;$installedApp=$true
        Native $exe -Arguments @('_prepare-access')
        if(!$cold){
            if($kit -and ($Action -eq 'install' -or !(Test-Path -LiteralPath (Join-Path $source '.git')))){
                $source=Save-PntDeployment $kit
            }
            [IO.File]::WriteAllText($sourceFile,$source)
            [IO.File]::WriteAllText((Join-Path $root 'bin\pnt.cmd'),"@echo off`r`n`"$exe`" %*`r`n",[Text.Encoding]::ASCII)
            $bin=Join-Path $root 'bin';$machinePath=[Environment]::GetEnvironmentVariable('PATH','Machine')
            if(($machinePath -split ';') -notcontains $bin){[Environment]::SetEnvironmentVariable('PATH',($machinePath+';'+$bin),'Machine')}
            if(-not (Get-Service PNT -ErrorAction SilentlyContinue)){New-Service -Name PNT -DisplayName 'PNT cluster node' -BinaryPathName ('"'+$exe+'" serve') -StartupType Automatic | Out-Null;$createdService=$true}
            Set-Service PNT -StartupType Automatic
            Native sc.exe -Arguments @('failure','PNT','reset=','86400','actions=','restart/5000/restart/10000/restart/30000')
        }
        if($LocalOnly -and !$cold){
            $override=Join-Path $config "local-update-$Operation.tmp"
            [IO.File]::WriteAllLines($override,@($releaseRevision,[string][DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()))
            Move-Item -LiteralPath $override -Destination (Join-Path $config 'local-update') -Force
        }
        if($cold){
            Assert-PntColdServiceStopped
            Begin-Stage 'Preparing the coordinator assignment' 90
            $bootstrapState='pending'
            $assignment=@(& $exe _coordinator-bootstrap import $releaseRevision $CoordinatorConfig)
            if($LASTEXITCODE -ne 0 -or $assignment.Count -ne 1 -or $assignment[0] -cnotin @('prepared','existing')){
                throw 'Could not prepare the coordinator assignment.'
            }
            $bootstrapState=$assignment[0]
        }
        Begin-Stage 'Starting Windows service' 95
        if($cold){
            Assert-PntColdServiceStopped
            $coldStartAttempted=$true
        }
        Start-Service PNT;Start-Sleep 2;if((Get-Service PNT).Status -ne 'Running'){throw 'Service failed to start.'}
        Stage 'Windows service started'
        if($maintenancePending -and (Clear-UpdateMaintenance)){$maintenancePending=$false;Stage 'Update status cleared'}
        if($cold){
            Native $exe -Arguments @('_coordinator-bootstrap','verify',$releaseRevision)
            $source=Save-PntDeployment $kit
            [IO.File]::WriteAllText($sourceFile,$source)
        }else{
            try {
                if($kit -and (Test-Path -LiteralPath (Join-Path $kit 'web.zip') -PathType Leaf)){
                    Native $exe -Arguments @('cache','web-publish','installed',(Join-Path $kit 'web.zip'))
                }elseif(!$kit -and (Test-Path -LiteralPath (Join-Path $source 'web\index.html') -PathType Leaf)){
                    Native $exe -Arguments @('cache','web-publish-directory','installed',(Join-Path $source 'web'))
                }
            }catch{Write-Output ('Web assets could not be published to PNT Storage: '+$_.Exception.Message)}
        }
        if((-not $kit) -or ($kitWorker -and (Test-Path -LiteralPath $kitWorker) -and
            (Select-String -LiteralPath $kitWorker -SimpleMatch "'_install-storage-shell'" -Quiet))){
            Native $exe -Arguments @('_install-storage-shell')
            Stage 'Explorer properties ready'
        }
        if(-not $LocalOnly -and (!$kit -or $Action -eq 'install') -and $releaseRevision -match '^[a-f0-9]{40}$'){
            try{Native $exe -Arguments @('cache','release-publish',$releaseRevision,$rid,$exe,$source)}
            catch{Write-Output ("PNT release could not be cached: " + $_.Exception.Message)}
        }
        $success=$true;Begin-Stage 'Operation completed' 100;Stage 'Operation completed'
    }finally{
        if(-not $success){
            if($cold -and $installedApp){
                $service=Get-Service -Name PNT -ErrorAction SilentlyContinue
                if($coldStartAttempted -or !$service -or $service.Status -ne 'Stopped'){
                    $keepBackup=$true
                    try{Stop-Service PNT -ErrorAction Stop;Assert-PntColdServiceStopped}
                    catch{Write-Output ('Could not confirm that PNT stopped: '+$_.Exception.Message)}
                }elseif($bootstrapState -eq 'pending'){
                    $keepBackup=$true
                }elseif($bootstrapState -eq 'prepared'){
                    try{Native $exe -Arguments @('_coordinator-bootstrap','rollback',$releaseRevision)}
                    catch{$keepBackup=$true;Write-Output $_.Exception.Message}
                }
                if($keepBackup){Write-Output ("Previous application kept at $backup. Check the migration state before starting PNT.")}
            }
            if($createdService){Stop-Service PNT -ErrorAction SilentlyContinue;& sc.exe delete PNT | Out-Null}
            if(!$keepBackup -and $backup -and (Test-Path $backup)){
                Stop-Service PNT -ErrorAction SilentlyContinue
                if(Test-Path $app){$failed=Join-Path $root ('app-failed-'+$Operation);Move-Managed $app $failed}
                Move-Managed $backup $app
            }
            elseif($Action -eq 'install' -and $installedApp -and (Test-Path $app)){$failed=Join-Path $root ('app-failed-'+$Operation);Move-Managed $app $failed}
            if($stopped){Start-Service PNT -ErrorAction SilentlyContinue}
            if($maintenancePending -and (Test-Path $exe) -and (Get-Service PNT -ErrorAction SilentlyContinue).Status -eq 'Running'){
                $null=Clear-UpdateMaintenance
            }
        }
        try{
            Remove-Managed $temp
            if($success -or $installedApp){
                $cleaner=if($failed){Join-Path $failed 'pnt.exe'}else{$exe}
                if(Test-Path -LiteralPath $cleaner -PathType Leaf){
                    $previousExitCode=$LASTEXITCODE
                    try{Native $cleaner -Arguments @('_cleanup-update-temp')}
                    catch{Write-Verbose ('PNT could not remove stale temporary archives: '+$_.Exception.Message)}
                    finally{$global:LASTEXITCODE=$previousExitCode}
                }
            }
            if($success){Remove-Managed $backup}
            elseif(!$backup -or !(Test-Path -LiteralPath $backup)){Remove-Managed $failed}
        }finally{if($lock){$lock.Dispose()}}
        [IO.File]::WriteAllText($result,$(if($success){'0'}else{'1'}))
    }
}catch{[Console]::Error.WriteLine($_.Exception.Message);exit 1}
