# Windows PowerShell 5.1 or PowerShell 7+. Set PARRY_VERSION to pin a release.
# PARRY_PROFILE=1 or 0 answers the optional Windows Terminal prompt.
# Keep functions and preference changes local when piped to Invoke-Expression.
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $base = 'https://github.com/Itinerant18/parry/releases'
    $dest = Join-Path $env:LOCALAPPDATA 'Programs\parry'

    function Test-ParryPath([string]$PathValue) {
        foreach ($part in $PathValue.Split(';')) {
            if ($part.Trim().Trim('"').TrimEnd('\') -eq $dest) { return $true }
        }
        return $false
    }

    function Add-ParryPath {
        # Compare expanded paths but preserve the registry type and raw %VAR% entries.
        $key = Get-Item -LiteralPath 'HKCU:\Environment'
        $path = $key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
        if (-not (Test-ParryPath $env:Path)) {
            $env:Path = $env:Path.TrimEnd(';') + ';' + $dest
        }
        if (Test-ParryPath $key.GetValue('Path', '')) { return }

        $kind = if ($path) { $key.GetValueKind('Path') } else { 'ExpandString' }
        $new = if ($path) { $path.TrimEnd(';') + ';' + $dest } else { $dest }
        Set-ItemProperty -LiteralPath 'HKCU:\Environment' -Name Path -Value $new -Type $kind
        Write-Output "Added $dest to your user PATH."

        # Notify Explorer of the user PATH change without restarting it.
        try {
            if (-not ('Parry.Native' -as [type])) {
                Add-Type -Namespace Parry -Name Native -MemberDefinition @'
[DllImport("user32.dll", CharSet=CharSet.Auto)]
public static extern IntPtr SendMessageTimeout(IntPtr h, uint m, UIntPtr w,
    string l, uint f, uint t, out UIntPtr r);
'@
            }
            $result = [UIntPtr]::Zero
            $sent = [Parry.Native]::SendMessageTimeout([IntPtr]0xffff, 0x1A, [UIntPtr]::Zero, 'Environment', 2, 5000, [ref]$result)
            if ($sent -eq [IntPtr]::Zero) { throw 'Notification timed out.' }
        } catch {
            Write-Warning 'Explorer may need a sign-out and sign-in to pick up your new PATH.'
        }
    }

    function Install-ParryProfile {
        $answer = $env:PARRY_PROFILE
        if (-not $answer -and [Environment]::UserInteractive -and -not [Console]::IsInputRedirected) {
            $reply = Read-Host 'Add a "parry (native)" Windows Terminal profile with the Concept B icon? [Y/n]'
            if ($reply -match '^(y(es)?)?$') { $answer = '1' }
        }
        if ($answer -ne '1') { return }

        # The icon ships with the installer source, independently of the CLI ZIP.
        $png = Join-Path $tmp 'parry.png'
        $asset = 'contrib/windows-terminal/parry.png'
        $localIcon = if ($PSScriptRoot) { Join-Path $PSScriptRoot $asset }
        if ($localIcon -and (Test-Path -LiteralPath $localIcon -PathType Leaf)) {
            Copy-Item -LiteralPath $localIcon -Destination $png
        } else {
            $iconUrl = "https://raw.githubusercontent.com/Itinerant18/parry/master/$asset"
            Invoke-WebRequest -UseBasicParsing -Uri $iconUrl -OutFile $png
        }
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $png).Hash -ne 'ee964b85185d6b683d96fb595dba1ee7954a5f084814eba5067aa35cb4031b72') {
            throw 'SHA-256 mismatch for the Concept B icon.'
        }

        # Use the same fragment and GUID as contrib/windows-terminal/parry-native.json.
        $dir = Join-Path $env:LOCALAPPDATA 'Microsoft\Windows Terminal\Fragments\parry'
        $null = New-Item -ItemType Directory -Path $dir -Force
        $icon = Join-Path $dir 'parry.png'
        Copy-Item -LiteralPath $png -Destination $icon -Force
        $entry = @{
            guid = '{90710fa0-25f5-4edf-97d5-013ac339be87}'
            name = 'parry (native)'
            commandline = '"' + $target + '"'
            startingDirectory = '%USERPROFILE%'
            icon = $icon
        }
        $json = @{ profiles = @($entry) } | ConvertTo-Json -Depth 4
        [IO.File]::WriteAllText((Join-Path $dir 'parry-native.json'), $json, [Text.UTF8Encoding]::new($false))
        Write-Output 'Restart Windows Terminal to select the "parry (native)" profile.'
    }

    $arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    switch ($arch) {
        'AMD64' { $arch = 'amd64' }
        'ARM64' { $arch = 'arm64' }
        default { throw "Unsupported architecture $arch." }
    }

    $tag = $env:PARRY_VERSION
    if (-not $tag) {
        # Resolve the release once so both files come from the same tag.
        $request = [Net.HttpWebRequest]::Create("$base/latest")
        $request.AllowAutoRedirect = $false
        $request.Method = 'HEAD'
        $response = $request.GetResponse()
        try { $location = $response.Headers['Location'] } finally { $response.Close() }
        if (-not $location) { throw 'Cannot resolve the latest release.' }
        $tag = ($location -split '/')[-1]
    }
    if ($tag -cnotmatch '\Av[0-9][a-zA-Z0-9.+-]*\z') { throw 'Invalid version (expected e.g. v0.6.1).' }
    $archive = "parry_$($tag.Substring(1))_windows_$arch.zip"

    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('parry-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $tmp
    try {
        Write-Output "Downloading parry $tag for windows/$arch..."
        $zip = Join-Path $tmp $archive
        $checksums = Join-Path $tmp 'checksums.txt'
        Invoke-WebRequest -UseBasicParsing -Uri "$base/download/$tag/$archive" -OutFile $zip
        Invoke-WebRequest -UseBasicParsing -Uri "$base/download/$tag/checksums.txt" -OutFile $checksums

        $lines = @(Get-Content -LiteralPath $checksums | Where-Object {
            ($_ -split '\s+', 3)[1] -cin @($archive, "*$archive")
        })
        if ($lines.Count -ne 1 -or $lines[0] -cnotmatch '^([0-9a-fA-F]{64})\s+\S+\s*$') {
            throw "Missing, invalid or duplicate checksum for $archive."
        }
        $want = $Matches[1]
        $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash
        if ($got -ne $want) { throw "SHA-256 mismatch for $archive. Nothing installed." }
        Write-Output 'SHA-256 verified.'

        $stage = Join-Path $tmp 'unpacked'
        Expand-Archive -LiteralPath $zip -DestinationPath $stage
        $exe = Join-Path $stage 'parry.exe'
        if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Archive is missing parry.exe.' }
        $null = New-Item -ItemType Directory -Path $dest -Force
        $target = Join-Path $dest 'parry.exe'
        try { Copy-Item -LiteralPath $exe -Destination $target -Force }
        catch { throw "Cannot replace $target. Close any running parry and retry. $_" }

        & $target --version
        if ($LASTEXITCODE -ne 0) { throw "Failed to run $target --version." }
        Write-Output "Installed $target"
        if ($env:PARRY_NO_PATH -ne '1') { Add-ParryPath }
        try { Install-ParryProfile }
        catch { Write-Warning "Skipped the optional Windows Terminal profile. $_" }

        if ($env:PARRY_NO_PATH -ne '1') {
            Write-Output 'Type parry in any File Explorer address bar or run parry init to pick a provider. Choose 0 to stay offline.'
        }
        # Windows has no kernel read-only sandbox. Keep the CLI's safety limits visible.
        Write-Output 'Native Windows uses static checks only for :ro. --auto-read is disabled.'
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}
