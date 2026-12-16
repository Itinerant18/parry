# Install a per-user Windows Terminal fragment from this checkout.
$ErrorActionPreference = 'Stop'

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
$directory = Join-Path $env:LOCALAPPDATA 'Microsoft\Windows Terminal\Fragments\parry'
$destination = Join-Path $directory 'parry.json'
New-Item -ItemType Directory -Path $directory -Force | Out-Null
Copy-Item -LiteralPath $source -Destination $destination -Force
Write-Output "Installed $destination. Restart Windows Terminal and select parry from the profile menu."
