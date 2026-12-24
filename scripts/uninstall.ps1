<#
.SYNOPSIS
    Removes LinkFuse: its startup task, its shortcuts and C:\Program Files\LinkFuse. Asks before
    deleting your settings, data use and log.

.DESCRIPTION
    Asks for administrator rights (a UAC prompt). LinkFuse removes its routes and virtual adapter
    whenever it stops, so quitting it first is all that's needed for those. Windows keeps the
    Wintun driver, which other VPN apps (such as WireGuard) use too; docs/guide.md says how to
    remove it if none of them needs it.
#>
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Windows' own folders are asked from Windows, not read from environment variables: a program
# running as you can change those for the programs you start later, also as administrator.
$PowerShell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'

$me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    # Run again with administrator rights; this window has nothing more to do.
    try {
        Start-Process -FilePath $PowerShell -Verb RunAs -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    } catch {
        Write-Host "Not uninstalled: administrator rights were not given ($($_.Exception.Message))" -ForegroundColor Red
        Read-Host 'Press Enter to close' | Out-Null
    }
    exit
}

# Whether a folder is really a link to another folder (a junction or symbolic link).
function Test-Link([string] $Path) {
    [bool]((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)
}

# Delete LinkFuse's own files from one of your folders, by name, then the folder if that left
# it empty. Never a whole folder tree: this runs as administrator in a folder any program
# running as you can change, so it must not follow a link planted there to somewhere else.
# $Pattern also deletes the files in that folder (not below it) whose whole name matches it.
# A file that is a link is deleted itself, never the file it points to.
function Remove-OwnFiles([string] $Folder, [string[]] $Names, [string] $Pattern = '') {
    if (-not (Test-Path -LiteralPath $Folder -PathType Container)) { return }
    if (Test-Link $Folder) {
        Write-Host "  skipped $Folder (it is a link to another folder)"
        return
    }
    foreach ($name in $Names) {
        $file = Join-Path $Folder $name
        if (Test-Path -LiteralPath $file -PathType Leaf) { Remove-Item -LiteralPath $file -Force }
    }
    if ($Pattern) {
        foreach ($item in @(Get-ChildItem -LiteralPath $Folder -Force -File | Where-Object { $_.Name -match $Pattern })) {
            Remove-Item -LiteralPath $item.FullName -Force
        }
    }
    if (@(Get-ChildItem -LiteralPath $Folder -Force).Count -eq 0) {
        [IO.Directory]::Delete($Folder, $false)
        Write-Host "  removed $Folder"
    } else {
        Write-Host "  removed LinkFuse's files from $Folder (other files there were kept)"
    }
}

Write-Host 'Uninstalling LinkFuse...'
try {
    $programFiles = [Environment]::GetFolderPath('ProgramFiles')
    if (-not $programFiles) { throw 'Windows did not say where Program Files is.' }
    $Dest = Join-Path $programFiles 'LinkFuse'

    if (Get-Process -Name linkfuse-gui, linkfuse -ErrorAction SilentlyContinue) {
        throw 'LinkFuse is running. Quit it first (tray icon > Quit LinkFuse), then run this again.'
    }
    # "Start when I log in".
    if (Get-ScheduledTask -TaskPath '\' -TaskName 'LinkFuse' -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskPath '\' -TaskName 'LinkFuse' -Confirm:$false
        Write-Host '  removed the startup task (Start when I log in)'
    }
    $shortcuts = @(
        (Join-Path ([Environment]::GetFolderPath('Desktop')) 'LinkFuse.lnk'),
        (Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'LinkFuse.lnk')
    )
    foreach ($lnk in $shortcuts) {
        if (Test-Path -LiteralPath $lnk -PathType Leaf) {
            Remove-Item -LiteralPath $lnk -Force
            Write-Host "  removed $lnk"
        }
    }
    if (Test-Path -LiteralPath $Dest -PathType Container) {
        if (Test-Link $Dest) { throw "$Dest is a link to another folder; remove it by hand." }
        Remove-Item -LiteralPath $Dest -Recurse -Force
        Write-Host "  removed $Dest"
    }
    # The pairing records (HKEY_LOCAL_MACHINE\SOFTWARE\LinkFuse), in the 64-bit registry view
    # LinkFuse uses, also when this runs in a 32-bit PowerShell. Only administrators can
    # change that key. They go for every Windows user. A new install asks the one who installs
    # to confirm their pairing again; other users confirm theirs in the window.
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $record = $hklm.OpenSubKey('SOFTWARE\LinkFuse')
        if ($null -ne $record) {
            # Left only by a LinkFuse that didn't stop cleanly (see docs/guide.md, Mobile Hotspot).
            $settings = $record.OpenSubKey('HostSettings')
            $changed = $false
            if ($null -ne $settings) {
                $changed = $settings.ValueCount -gt 0
                $settings.Close()
            }
            $record.Close()
            $hklm.DeleteSubKeyTree('SOFTWARE\LinkFuse')
            Write-Host '  removed the pairing records (HKEY_LOCAL_MACHINE\SOFTWARE\LinkFuse)'
            Write-Host '  (after a new install, each Windows user confirms their pairing again: Settings > Tunnel)'
            if ($changed) {
                Write-Host '  Restart Windows if Mobile Hotspot does not work: LinkFuse did not stop cleanly last time.'
            }
        }
    } finally {
        $hklm.Close()
    }

    Write-Host ''
    $answer = Read-Host 'Also delete your LinkFuse settings, data use and log? (y/N)'
    if ($answer -match '^\s*(y|yes)\s*$') {
        $roaming = [Environment]::GetFolderPath('ApplicationData')
        $local = [Environment]::GetFolderPath('LocalApplicationData')
        if ($roaming) {
            # The pattern: a new tunnel key's temp file left by a crash (tunnel-key.bin.<pid>.tmp).
            Remove-OwnFiles (Join-Path $roaming 'LinkFuse') @('linkfuse.toml', 'linkfuse.toml.bak', 'linkfuse.toml.tmp', 'usage.toml', 'usage.toml.tmp', 'usage-history.toml', 'usage-history.toml.tmp', 'usage-history.toml.bad', 'usage-history.toml.bad2', 'usage-history.toml.bad3', 'usage-history.toml.bad4', 'usage-history.toml.bad5', 'usage-history.toml.bad6', 'usage-history.toml.bad7', 'usage-history.toml.bad8', 'usage-history.toml.bad9', 'linkfuse.toml.bak.tmp', 'tunnel-key.bin', 'tunnel-key.bin.tmp', 'tunnel-key.bin.old', 'game-routes.toml', 'game-routes.toml.tmp') '^tunnel-key\.bin\.[0-9]+\.tmp$'
        }
        if ($local) {
            Remove-OwnFiles (Join-Path $local 'LinkFuse') @('linkfuse-gui.log', 'linkfuse-gui.prev.log', 'linkfuse.log', 'linkfuse.prev.log', 'crash.log', 'crash.log.tmp', 'linkfuse-gui.lock', 'show-window', 'show-window.tmp')
        }
        $keys = @(
            'HKCU:\Software\Classes\AppUserModelId\LinkFuse.App',
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\LinkFuse.App'
        )
        foreach ($k in $keys) {
            if (Test-Path -LiteralPath $k) {
                Remove-Item -LiteralPath $k -Recurse -Force
                Write-Host "  removed $k"
            }
        }
    } else {
        Write-Host '  kept your settings and data use (in %APPDATA%\LinkFuse)'
    }
    Write-Host ''
    Write-Host 'LinkFuse is uninstalled.' -ForegroundColor Green
} catch {
    Write-Host ''
    Write-Host "Not uninstalled: $($_.Exception.Message)" -ForegroundColor Red
}
Write-Host ''
Read-Host 'Press Enter to close' | Out-Null
