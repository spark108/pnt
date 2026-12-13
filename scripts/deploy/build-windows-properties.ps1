param(
    [Parameter(Mandatory=$true)][ValidateSet('win-x64','win-arm64')][string]$Runtime,
    [Parameter(Mandatory=$true)][string]$Output
)
$ErrorActionPreference='Stop'
$nativeArchitecture=if($env:PROCESSOR_ARCHITEW6432){$env:PROCESSOR_ARCHITEW6432}else{$env:PROCESSOR_ARCHITECTURE}
$hostPlatform=if($nativeArchitecture -eq 'ARM64'){'aarch64'}else{'x86_64'}
$target=if($Runtime -eq 'win-arm64'){'aarch64-windows-gnu'}else{'x86_64-windows-gnu'}
$package="zig-$hostPlatform-windows-0.14.1"
$digest=if($hostPlatform -eq 'aarch64'){'b5aac0ccc40dd91e8311b1f257717d8e3903b5fefb8f659de6d65a840ad1d0e7'}else{'554f5378228923ffd558eac35e21af020c73789d87afeabf4bfd16f2e6feed2c'}
$tools=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'PNT\BuildTools'
$work=Split-Path ([IO.Path]::GetFullPath($Output)) -Parent
$install=Join-Path $tools $package
$zig=Join-Path $install 'zig.exe'

foreach($path in @((Split-Path $tools -Parent),$tools,$install,$zig)){
    if((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)){
        throw "The compiler path must not be a reparse point: $path"
    }
}
if(-not (Test-Path -LiteralPath $zig -PathType Leaf)){
    $zip=Join-Path $work "$package.zip"
    $unpacked=Join-Path $work 'compiler'
    curl.exe --fail --silent --show-error --location --connect-timeout 15 --max-time 180 "https://ziglang.org/download/0.14.1/$package.zip" --output $zip
    if($LASTEXITCODE -ne 0 -or (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $digest){
        throw 'Unable to download and verify the compiler for the PNT Explorer extension.'
    }
    Expand-Archive -LiteralPath $zip -DestinationPath $unpacked
    New-Item -ItemType Directory -Force -Path $tools | Out-Null
    Move-Item -LiteralPath (Join-Path $unpacked $package) -Destination $install
}

$checkout=Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$native=Join-Path $checkout 'storage-native'
& $zig c++ -target $target -std=c++17 -O2 -Wall -Wextra -Werror -DUNICODE -D_UNICODE -shared -static -s -o $Output `
    (Join-Path $native 'windows-properties.cpp') (Join-Path $native 'windows-properties.def') `
    -lcomctl32 -lole32 -lshell32 -luuid -luser32 -lgdi32
if($LASTEXITCODE -ne 0){throw 'Could not build the PNT Explorer extension.'}
