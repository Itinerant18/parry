# Install a per-user Windows Terminal fragment from this checkout.
param(
    [switch]$Native,
    [string]$Executable = 'parry.exe',
    # Copy parry.exe to %LOCALAPPDATA%\Programs\parry and add it to the user PATH,
    # so typing "parry" in a File Explorer address bar opens parry in that folder.
    [switch]$AddToPath,
    # Per-user (no admin) right-click "Open in Parry" on folders and folder backgrounds.
    [switch]$ContextMenu,
    [switch]$UninstallContextMenu
)

$ErrorActionPreference = 'Stop'

$directory = Join-Path $env:LOCALAPPDATA 'Microsoft\Windows Terminal\Fragments\parry'
$programs = Join-Path $env:LOCALAPPDATA 'Programs\parry'
$menuKeys = 'HKCU:\Software\Classes\Directory\Background\shell\Parry', 'HKCU:\Software\Classes\Directory\shell\Parry'

function Find-Parry {
    $local = Join-Path $programs 'parry.exe'
    if (Test-Path -LiteralPath $local) { return $local }
    $binary = Get-Command $Executable -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $binary -or $binary.Name -ne 'parry.exe') { throw 'Specify the path to parry.exe with -Executable.' }
    return $binary.Source
}

if ($UninstallContextMenu) {
    foreach ($key in $menuKeys) { Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction SilentlyContinue }
    Write-Output 'Removed the "Open in Parry" context menu.'
    return
}

if ($AddToPath -or $ContextMenu) {
    $null = New-Item -ItemType Directory -Path $programs -Force
    if ($AddToPath) {
        $source = Find-Parry
        $target = Join-Path $programs 'parry.exe'
        if ($source -ne $target) { Copy-Item -LiteralPath $source -Destination $target -Force }
        # Edit the registry value directly so %VAR% entries stay expandable.
        $envKey = Get-Item 'HKCU:\Environment'
        $path = $envKey.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
        $kind = if ($path) { $envKey.GetValueKind('Path') } else { 'ExpandString' }
        if (($path -split ';') -notcontains $programs) {
            $new = if ($path) { $path.TrimEnd(';') + ';' + $programs } else { $programs }
            Set-ItemProperty -Path 'HKCU:\Environment' -Name Path -Value $new -Type $kind
        }
        # Tell Explorer the environment changed so the address bar sees the new PATH.
        Add-Type -Namespace Parry -Name Native -MemberDefinition '[DllImport("user32.dll", CharSet=CharSet.Auto, SetLastError=true)] public static extern IntPtr SendMessageTimeout(IntPtr h, uint m, UIntPtr w, string l, uint f, uint t, out UIntPtr r);'
        $result = [UIntPtr]::Zero
        $null = [Parry.Native]::SendMessageTimeout([IntPtr]0xffff, 0x1A, [UIntPtr]::Zero, 'Environment', 2, 5000, [ref]$result)
        Write-Output "Installed $target and added $programs to the user PATH. Type parry in a File Explorer address bar and press Enter."
    }
    if ($ContextMenu) {
        $exe = Find-Parry
        $icon = Join-Path $programs 'parry.ico'
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'parry.ico') -Destination $icon -Force
        $wt = Get-Command wt.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        $command = if ($wt) { "`"$($wt.Source)`" -p `"parry (native)`" -d `"%V`"" } else { "`"$exe`" --dir `"%V`"" }
        foreach ($key in $menuKeys) {
            $null = New-Item -Path $key -Force
            Set-ItemProperty -LiteralPath $key -Name '(default)' -Value 'Open in Parry'
            Set-ItemProperty -LiteralPath $key -Name Icon -Value $icon
            $null = New-Item -Path "$key\command" -Force
            Set-ItemProperty -LiteralPath "$key\command" -Name '(default)' -Value $command
        }
        Write-Output 'Added "Open in Parry" to the File Explorer right-click menu (Windows 11: under Show more options).'
    }
    return
}
if ($Native) {
    $binary = Get-Command $Executable -CommandType Application | Select-Object -First 1
    if ($binary.Name -ne 'parry.exe') { throw 'Specify the path to parry.exe.' }
    $destination = Join-Path $directory 'parry-native.json'
    $fragment = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'parry-native.json') | ConvertFrom-Json
    $fragment.profiles[0].commandline = '"' + $binary.Source + '"'
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'parry.png') -Destination (Join-Path $directory 'parry.png') -Force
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
