<#
.SYNOPSIS
    Installs LinkFuse into C:\Program Files\LinkFuse, with shortcuts on the desktop and in the
    Start menu that start it as administrator.

.DESCRIPTION
    Takes linkfuse-gui.exe, linkfuse.exe, wintun.dll and Wintun's licence from the folder this
    script is in or, in the LinkFuse source folder, from target\release and third_party\wintun.
    wintun.dll must be the WireGuard-signed 0.14.1 build; its SHA-256 is checked. Asks for
    administrator rights (a UAC prompt). To update, quit LinkFuse first, then run it again: your
    settings stay where they are.

    When the programs come from target\release, it first compares their version with the one in
    Cargo.toml and their build time with the last git commit, and asks before it installs a build
    that looks old.

.PARAMETER CheckOnly
    Runs only that build check (no administrator rights, nothing is copied) and exits with 0 if
    it would install, 1 if it would stop. For trying the check.
#>
param([switch] $CheckOnly)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$WintunSha256 = 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
# Windows' own folders are asked from Windows, not read from environment variables: a program
# running as you can change those for the programs you start later, also as administrator.
$PowerShell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'

$me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $CheckOnly -and -not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    # Run again with administrator rights; this window has nothing more to do.
    try {
        Start-Process -FilePath $PowerShell -Verb RunAs -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    } catch {
        Write-Host "Not installed: administrator rights were not given ($($_.Exception.Message))" -ForegroundColor Red
        Read-Host 'Press Enter to close' | Out-Null
    }
    exit
}

# The first of these (relative to this script's folder) that exists, or $null.
function Find-File([string[]] $Candidates) {
    foreach ($c in $Candidates) {
        $p = Join-Path $PSScriptRoot $c
        if (Test-Path -LiteralPath $p -PathType Leaf) { return (Resolve-Path -LiteralPath $p).Path }
    }
    $null
}

# The version in [workspace.package] of the root Cargo.toml, or $null.
function Get-WorkspaceVersion([string] $CargoToml) {
    if (-not (Test-Path -LiteralPath $CargoToml -PathType Leaf)) { return $null }
    $inSection = $false
    foreach ($line in (Get-Content -LiteralPath $CargoToml -TotalCount 200)) {
        if ($line -match '^\s*\[(.+?)\]\s*$') { $inSection = ($Matches[1] -eq 'workspace.package'); continue }
        if ($inSection -and $line -match '^\s*version\s*=\s*"([^"]+)"') { return $Matches[1] }
    }
    $null
}

# The time of the last git commit (UTC), or $null if git.exe is not in its usual folder under
# Program Files or it says nothing. git is never looked up on PATH: this runs as administrator.
function Get-LastCommitTime([string] $RepoDir) {
    $programFiles = [Environment]::GetFolderPath('ProgramFiles')
    if (-not $programFiles) { return $null }
    foreach ($rel in @('Git\cmd\git.exe', 'Git\bin\git.exe')) {
        $git = Join-Path $programFiles $rel
        if (-not (Test-Path -LiteralPath $git -PathType Leaf)) { continue }
        try {
            $out = & $git --no-pager -C $RepoDir log -1 --format=%ct 2>$null
            $seconds = 0L
            if ($LASTEXITCODE -eq 0 -and [long]::TryParse(([string] $out).Trim(), [ref] $seconds)) {
                return [DateTimeOffset]::FromUnixTimeSeconds($seconds).UtcDateTime
            }
        } catch { }
        return $null
    }
    $null
}

# Prints what is about to be installed (version and build time of each program). With
# $Compare, also compares them with the source folder: the version must be the one in
# Cargo.toml and the build must not be older than the last commit. If something looks wrong,
# prints it and asks; the default answer is no. Returns $true to go on.
function Confirm-Build([string[]] $Exes, [bool] $Compare, [string] $CargoToml, [string] $RepoDir) {
    $wantVersion = $null
    $commit = $null
    if ($Compare) {
        $wantVersion = Get-WorkspaceVersion $CargoToml
        $commit = Get-LastCommitTime $RepoDir
        if (-not $wantVersion) { Write-Host '  (the version in Cargo.toml was not found: version not checked)' }
        if (-not $commit) { Write-Host '  (git was not found or said nothing: build time not checked)' }
    }
    $problems = @()
    foreach ($exe in $Exes) {
        $item = Get-Item -LiteralPath $exe
        $name = $item.Name
        $version = [string] $item.VersionInfo.ProductVersion
        $built = $item.LastWriteTimeUtc
        Write-Host ("  {0}: version {1}, built {2}" -f $name, $(if ($version) { $version } else { '(none)' }), $built.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss'))
        if ($wantVersion -and $version -ne $wantVersion) {
            $problems += "$name is version $version, but the source is version $wantVersion."
        }
        if ($commit -and $built -lt $commit) {
            $problems += "$name was built $($built.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss')), before the last commit ($($commit.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss'))). Run cargo build --release again."
        }
    }
    if ($commit) { Write-Host ("  last commit: {0}" -f $commit.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss')) }
    if ($wantVersion) { Write-Host "  source version: $wantVersion" }
    if ($problems.Count -eq 0) { return $true }
    Write-Host ''
    foreach ($p in $problems) { Write-Host "  $p" -ForegroundColor Yellow }
    # No answer (the input is closed, or just Enter) means no.
    $answer = Read-Host 'Install anyway? (y/N)'
    if ($null -eq $answer) { return $false }
    return (([string] $answer).Trim() -imatch '^(y|yes)$')
}

Write-Host 'Installing LinkFuse...'
try {
    $programFiles = [Environment]::GetFolderPath('ProgramFiles')
    if (-not $programFiles) { throw 'Windows did not say where Program Files is.' }
    $Dest = Join-Path $programFiles 'LinkFuse'

    if (-not $CheckOnly -and (Get-Process -Name linkfuse-gui, linkfuse -ErrorAction SilentlyContinue)) {
        throw 'LinkFuse is running. Quit it first (tray icon > Quit LinkFuse), then run this again.'
    }
    $wanted = [ordered]@{
        'linkfuse-gui.exe'   = @('linkfuse-gui.exe', '..\target\release\linkfuse-gui.exe')
        'linkfuse.exe'       = @('linkfuse.exe', '..\target\release\linkfuse.exe')
        'wintun.dll'         = @('wintun.dll', '..\third_party\wintun\wintun.dll')
        'WINTUN-LICENSE.txt' = @('WINTUN-LICENSE.txt', '..\third_party\wintun\LICENSE.txt')
        'linkfuse.png'       = @('linkfuse.png', '..\assets\icons\linkfuse-256.png')
    }
    $files = [ordered]@{}
    foreach ($name in $wanted.Keys) {
        $found = Find-File $wanted[$name]
        if (-not $found -and $name -ne 'linkfuse.png') {
            throw "$name was not found next to this script or in the LinkFuse folder. For wintun.dll and its licence, download wintun-0.14.1.zip from https://www.wintun.net and put wintun\bin\amd64\wintun.dll (and LICENSE.txt, as WINTUN-LICENSE.txt) next to this script."
        }
        if ($found) { $files[$name] = $found }
    }

    # Say what is installed. A build taken from target\release is checked against the source;
    # a release folder (programs next to this script) is not.
    $srcRoot = Split-Path -Parent $PSScriptRoot
    $releaseDir = [IO.Path]::GetFullPath((Join-Path $srcRoot 'target\release'))
    $exes = @($files['linkfuse-gui.exe'], $files['linkfuse.exe'])
    $fromRelease = ((Split-Path -Parent $exes[0]) -ieq $releaseDir) -or ((Split-Path -Parent $exes[1]) -ieq $releaseDir)
    $go = Confirm-Build $exes $fromRelease (Join-Path $srcRoot 'Cargo.toml') $srcRoot
    if ($CheckOnly) {
        Write-Host ''
        Write-Host $(if ($go) { 'Check only: it would install.' } else { 'Check only: it would stop.' })
        exit $(if ($go) { 0 } else { 1 })
    }
    if (-not $go) { throw 'You chose not to install this build.' }

    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $files['wintun.dll']).Hash.ToLowerInvariant()
    if ($hash -ne $WintunSha256) {
        throw "wintun.dll is not the WireGuard-signed 0.14.1 build LinkFuse needs (its SHA-256 is $hash)."
    }

    New-Item -ItemType Directory -Force -Path $Dest | Out-Null
    foreach ($name in $files.Keys) {
        Copy-Item -LiteralPath $files[$name] -Destination (Join-Path $Dest $name) -Force
        Write-Host "  copied $name"
    }
    # The copy that was installed is the one that was checked.
    $installed = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $Dest 'wintun.dll')).Hash.ToLowerInvariant()
    if ($installed -ne $WintunSha256) {
        Remove-Item -LiteralPath (Join-Path $Dest 'wintun.dll') -Force
        throw 'wintun.dll changed while it was being installed; it was removed again. Run this again.'
    }

    # Shortcuts that start LinkFuse as administrator (whole-system mode needs it).
    $exe = Join-Path $Dest 'linkfuse-gui.exe'
    $shell = New-Object -ComObject WScript.Shell
    $shortcuts = @(
        (Join-Path ([Environment]::GetFolderPath('Desktop')) 'LinkFuse.lnk'),
        (Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'LinkFuse.lnk')
    )
    foreach ($lnk in $shortcuts) {
        $s = $shell.CreateShortcut($lnk)
        $s.TargetPath = $exe
        $s.WorkingDirectory = $Dest
        $s.IconLocation = "$exe,0"
        $s.Description = 'Combine your internet connections'
        $s.Save()
        # "Run as administrator" is flag 0x20 of byte 0x15 in a shortcut file (SLDF_RUNAS_USER).
        $bytes = [IO.File]::ReadAllBytes($lnk)
        $bytes[0x15] = $bytes[0x15] -bor 0x20
        [IO.File]::WriteAllBytes($lnk, $bytes)
        Write-Host "  shortcut $lnk"
    }
    Write-Host ''
    Write-Host "LinkFuse is installed in $Dest. Open it from the desktop or the Start menu." -ForegroundColor Green
} catch {
    Write-Host ''
    Write-Host "Not installed: $($_.Exception.Message)" -ForegroundColor Red
}
Write-Host ''
Read-Host 'Press Enter to close' | Out-Null
