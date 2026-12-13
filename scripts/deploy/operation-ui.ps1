# Foreground-only viewer. The detached worker keeps writing durable log/state files.
function ConvertTo-PntPlainText([string]$Text) {
    $Text -replace '\x1B(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1B]*(?:\x07|\x1B\\))','' -replace '\r\n?',([string][char]10) -replace '\t',' ' -replace '[\x00-\x09\x0B-\x1F\x7F]',''
}

function Format-PntOperationFrame {
    param([int]$Height,[int]$Width,[string]$Title,[int]$Percent,[string]$Stage,[string[]]$LogLines)

    $esc=[char]27
    $blue="$esc[37;44m"
    $gray="$esc[30;47m"
    $frame=[Text.StringBuilder]::new()
    [void]$frame.Append("$blue$esc[2J")
    $logRows=[Math]::Max(1,[int][Math]::Floor($Height/3))
    $logTop=$Height-$logRows
    if($logTop -ge 8 -and $Width -ge 24){
        $boxWidth=[Math]::Min(72,$Width-4)
        $left=1+[int][Math]::Floor(($Width-$boxWidth)/2)
        $top=[Math]::Min($logTop-7,1+[int][Math]::Floor(($Height-6)/2))
        $inside=$left+2
        $padding=' '*$boxWidth
        for($row=$top;$row -lt $top+6;$row++){
            [void]$frame.Append("$esc[$($row+1);$($left+2)H$esc[40m$padding$esc[$row;${left}H$gray$padding")
        }
        $label=$Stage.Substring(0,[Math]::Min($Stage.Length,$boxWidth-4))
        $heading=$Title.Substring(0,[Math]::Min($Title.Length,$boxWidth-4))
        $barWidth=$boxWidth-10
        $filled=[int][Math]::Floor($Percent*$barWidth/100)
        $complete=' '*$filled
        $remaining=' '*($barWidth-$filled)
        [void]$frame.Append("$esc[$top;${inside}H$esc[34;47m$heading")
        [void]$frame.Append("$esc[$($top+2);${inside}H$gray$label")
        [void]$frame.Append(("$esc[$($top+4);${inside}H$esc[44m$complete$esc[100m$remaining$gray {0,3}%" -f $Percent))
    }else{
        $label="$Percent%  $Stage"
        [void]$frame.Append("$esc[1;1H"+$label.Substring(0,[Math]::Min($label.Length,$Width)))
    }

    if($logTop -gt 1){
        $heading=' Log '
        [void]$frame.Append("$esc[$logTop;1H$gray$esc[2K"+$heading.Substring(0,[Math]::Min($heading.Length,$Width)))
    }
    if($Height -gt 1){
        $row=$logTop+1
        for($i=[Math]::Max(0,$LogLines.Count-$logRows);$i -lt $LogLines.Count;$i++){
            $line=$LogLines[$i]
            [void]$frame.Append("$esc[$row;1H$blue"+$line.Substring(0,[Math]::Min($line.Length,$Width)))
            $row++
        }
    }
    $frame.ToString()
}

function Watch-PntOperation {
    param([string]$Directory,[string]$Operation,[Diagnostics.Process]$Process,[string]$Action='update')

    $esc=[char]27
    $terminal=$false
    $readers=@{}
    $partial=@{log='';err=''}
    $recent=[Collections.Generic.Queue[string]]::new()
    $logPath=Join-Path $Directory "$Operation.log"
    $statePath=Join-Path $Directory "$Operation.stage"
    $resultPath=Join-Path $Directory "$Operation.result"
    $stage='Preparing'
    $percent=0
    $lastStage=''
    $lastFrame=''
    $result=$null
    $title=if($Action -eq 'install'){'PNT installation'}else{'PNT update'}

    function Read-PntLogs {
        $changed=$false
        foreach($extension in @('log','err')){
            $path=Join-Path $Directory "$Operation.$extension"
            if(-not $readers.ContainsKey($extension) -and [IO.File]::Exists($path)){
                $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]'ReadWrite,Delete')
                $readers[$extension]=[IO.StreamReader]::new($stream,[Text.UTF8Encoding]::new($false),$true)
            }
            if(-not $readers.ContainsKey($extension)){continue}
            $chunk=$readers[$extension].ReadToEnd()
            if(-not $chunk){continue}
            $changed=$true
            $text=ConvertTo-PntPlainText $chunk
            if(-not $terminal){
                [Console]::Write($text)
                continue
            }
            $lines=($partial[$extension]+$text).Split([char]10)
            $partial[$extension]=$lines[$lines.Length-1]
            for($i=0;$i -lt $lines.Length-1;$i++){
                $recent.Enqueue($lines[$i])
                if($recent.Count -gt 128){[void]$recent.Dequeue()}
            }
        }
        return $changed
    }

    try{
        if(-not [Console]::IsOutputRedirected -and $env:TERM -ne 'dumb'){
            # Use VT capabilities exposed by the Windows console, including Windows Terminal.
            if(-not ('PntOperationConsole' -as [type])){
                Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class PntOperationConsole {
    [DllImport("kernel32.dll")] public static extern IntPtr GetStdHandle(int number);
    [DllImport("kernel32.dll")] public static extern bool GetConsoleMode(IntPtr handle, out uint mode);
    [DllImport("kernel32.dll")] public static extern bool SetConsoleMode(IntPtr handle, uint mode);
}
'@
            }
            $handle=[PntOperationConsole]::GetStdHandle(-11)
            [uint32]$oldMode=0
            if([PntOperationConsole]::GetConsoleMode($handle,[ref]$oldMode)){
                $terminal=[PntOperationConsole]::SetConsoleMode($handle,$oldMode -bor 5)
            }
            if($terminal){[Console]::Write("$esc[?1049h$esc[?25l$esc[?7l")}
        }
        while($true){
            if([IO.File]::Exists($resultPath)){
                $Process.WaitForExit()
                $result=[int]([IO.File]::ReadAllText($resultPath))
            }
            if([IO.File]::Exists($statePath)){
                try{
                    $stream=[IO.File]::Open($statePath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]'ReadWrite,Delete')
                    $reader=[IO.StreamReader]::new($stream)
                    try{$lines=$reader.ReadToEnd().Split([char]10)}
                    finally{$reader.Dispose()}
                    $value=0
                    if($lines.Length -ge 2 -and [int]::TryParse($lines[0],[ref]$value)){
                        $stage=(ConvertTo-PntPlainText $lines[1].TrimEnd([char]13)).Replace([char]10,' ')
                        $percent=[Math]::Min(100,[Math]::Max(0,$value))
                    }
                }catch [IO.IOException]{}
            }
            if(-not $terminal -and $stage -ne $lastStage){
                [Console]::WriteLine("--- $stage ---")
                $lastStage=$stage
            }
            $changed=Read-PntLogs
            if($terminal){
                $height=[Math]::Max(1,[Console]::WindowHeight)
                $width=[Math]::Max(1,[Console]::WindowWidth)
                $frameKey="$height;$width;$percent;$stage"
                if($changed -or $frameKey -ne $lastFrame){
                    $visible=$recent.ToArray()+@($partial.log,$partial.err).Where({$_ -ne ''})
                    [Console]::Write((Format-PntOperationFrame $height $width $title $percent $stage $visible))
                    $lastFrame=$frameKey
                }
            }
            if($null -ne $result){return $result}
            if($Process.HasExited){
                if([IO.File]::Exists($resultPath)){continue}
                [void](Read-PntLogs)
                throw 'Background worker exited without a result.'
            }
            Start-Sleep -Milliseconds 200
        }
    }finally{
        foreach($reader in $readers.Values){$reader.Dispose()}
        if($terminal){
            try{[Console]::Write("$esc[0m$esc[?7h$esc[?25h$esc[?1049l")}
            finally{[void][PntOperationConsole]::SetConsoleMode($handle,$oldMode)}
            if($null -eq $result -or $result -ne 0){
                $visible=$recent.ToArray()+@($partial.log,$partial.err).Where({$_ -ne ''})
                foreach($line in ($visible | Select-Object -Last 8)){[Console]::WriteLine($line)}
            }
        }
        [Console]::WriteLine('Log: '+$logPath)
        $errorLog=[IO.FileInfo]::new((Join-Path $Directory "$Operation.err"))
        if($errorLog.Exists -and $errorLog.Length -gt 0){
            [Console]::WriteLine('Error log: '+$errorLog.FullName)
        }
    }
}
