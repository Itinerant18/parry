# Install a per-user Windows Terminal fragment from this checkout.
param(
    [switch]$Native,
    [string]$Executable = 'parry.exe'
)

$ErrorActionPreference = 'Stop'

$directory = Join-Path $env:LOCALAPPDATA 'Microsoft\Windows Terminal\Fragments\parry'
if ($Native) {
    $binary = Get-Command $Executable -CommandType Application | Select-Object -First 1
    if ($binary.Name -ne 'parry.exe') { throw 'Specify the path to parry.exe.' }
    $destination = Join-Path $directory 'parry-native.json'
    $fragment = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'parry-native.json') | ConvertFrom-Json
    $fragment.profiles[0].commandline = '"' + $binary.Source + '"'
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
    [IO.File]::WriteAllText($destination, ($fragment | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
    Write-Output "Installed $destination. Restart Windows Terminal and select parry (native)."
    return
}

$wsl = Get-Command wsl.exe -CommandType Application -ErrorAction SilentlyContinue |
    Select-Object -First 1
if (-not $wsl) {
    throw 'WSL is required. Install WSL with the Ubuntu distribution first.'
}

# Match the login shell used by the profile. An alias cannot be used by exec.
& $wsl.Source -d Ubuntu -- bash -lc 'type -P parry' | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw 'Cannot find parry in Ubuntu. Check wsl.exe -l -v and install the Linux CLI on the Bash login PATH.'
}

$source = Join-Path $PSScriptRoot 'parry.json'
$iconSource = Join-Path $PSScriptRoot 'parry.png'
$destination = Join-Path $directory 'parry.json'
$iconDestination = Join-Path $directory 'parry.png'
New-Item -ItemType Directory -Path $directory -Force | Out-Null
Copy-Item -LiteralPath $source -Destination $destination -Force
Copy-Item -LiteralPath $iconSource -Destination $iconDestination -Force
Write-Output "Installed $destination and $iconDestination. Restart Windows Terminal and select parry from the profile menu."
