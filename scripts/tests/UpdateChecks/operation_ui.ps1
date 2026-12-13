param([switch]$Terminal)

$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../../deploy/operation-ui.ps1')
$folder=Join-Path ([IO.Path]::GetTempPath()) ('pnt-ui-'+[guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($folder) | Out-Null
$worker=Join-Path $folder 'worker.ps1'
[IO.File]::WriteAllText($worker,@'
param($Folder)
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText((Join-Path $Folder 'test.stage'),"10`nInstalling packages`n")
[Console]::WriteLine('package download live')
[Console]::Out.Flush();Start-Sleep -Milliseconds 500
[IO.File]::WriteAllText((Join-Path $Folder 'test.stage'),"55`nBuilding PNT`n")
$esc=[char]27
[Console]::WriteLine("$esc]0;hidden-title$([char]7)$esc[31mcompiler log live$esc[0m");[Console]::Error.WriteLine('diagnostic stderr')
[Console]::Out.Flush();Start-Sleep -Milliseconds 500
[IO.File]::WriteAllText((Join-Path $Folder 'test.result'),'7')
'@)
$child=Start-Process powershell.exe -WindowStyle Hidden -ArgumentList "-NoProfile -File `"$worker`" -Folder `"$folder`"" -PassThru -RedirectStandardOutput (Join-Path $folder 'test.log') -RedirectStandardError (Join-Path $folder 'test.err')
$original=[Console]::Out;$capture=[IO.StringWriter]::new()
$term=$env:TERM
try{
    $env:TERM=if($Terminal){'xterm-256color'}else{'dumb'}
    [Console]::SetOut($capture)
    $code=Watch-PntOperation -Directory $folder -Operation test -Process $child -Action install
}finally{
    [Console]::SetOut($original)
    $env:TERM=$term
    foreach($name in @('worker.ps1','test.log','test.err','test.stage','test.result')){
        [IO.File]::Delete((Join-Path $folder $name))
    }
    [IO.Directory]::Delete($folder)
}
$text=$capture.ToString()
$esc=[char]27
if($code -ne 7 -or -not $text.Contains('package download live') -or -not $text.Contains('compiler log live') -or -not $text.Contains('diagnostic stderr') -or $text.Contains('hidden-title')){
    throw 'Viewer lost logs or result, or emitted subprocess terminal escapes.'
}
if($Terminal){
    $restore="$esc[0m$esc[?7h$esc[?25h$esc[?1049l"
    if(-not $text.Contains("$esc[?1049h") -or -not $text.Contains('PNT installation') -or -not $text.Contains('55%') -or
        $text.IndexOf($restore) -lt 0 -or $text.LastIndexOf('diagnostic stderr') -lt $text.IndexOf($restore)){
        throw 'Terminal viewer did not show progress or restore the console before reporting the error.'
    }
}elseif($text.Contains($esc)){
    throw 'Plain viewer emitted terminal escapes.'
}
$frame=Format-PntOperationFrame 30 100 'PNT update' 60 'Installing dependencies' (1..30 | ForEach-Object {"package-$_"})
if(-not $frame.Contains("$esc[37;44m$esc[2J") -or -not $frame.Contains("$esc[20;1H") -or -not $frame.Contains(' Log ') -or
    -not $frame.Contains('PNT update') -or -not $frame.Contains('60%') -or -not $frame.Contains('package-30') -or $frame.Contains('package-20')){
    throw 'Full-screen progress frame lost the dialog or the log tail.'
}
$compact=Format-PntOperationFrame 5 18 'PNT update' 100 'Complete' @('last log line')
if(-not $compact.Contains("$esc[1;1H"+'100%  Complete') -or -not $compact.Contains("$esc[5;1H"+ "$esc[37;44mlast log line")){
    throw 'Compact view lost the progress or the log.'
}
foreach($path in @('pnt.ps1','scripts/deploy/operation-ui.ps1')){
    $tokens=$null;$errors=$null
    [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot "../../../$path"),[ref]$tokens,[ref]$errors) | Out-Null
    if($errors.Count){throw ($errors | Out-String)}
}
Write-Output "PASS: Windows progress dialog, log panel, stdout/stderr, exit code and syntax (terminal=$Terminal)."
