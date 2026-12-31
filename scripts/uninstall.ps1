<#
.SYNOPSIS
    Removes LinkFuse: its startup task, its shortcuts and C:\Program Files\LinkFuse. Asks before
    deleting your settings, data use and log.

.DESCRIPTION
    Asks for administrator rights (a UAC prompt). LinkFuse removes its routes and virtual adapter
    whenever it stops, so quitting it first is all that's needed for those. Windows keeps the
    Wintun driver, which other VPN apps (such as WireGuard) use too; docs/guide.md says how to
    remove it if none of them needs it.

.PARAMETER Relaunched
    Set by the script itself when it starts itself again as administrator.
#>
param([switch] $Relaunched)
# Load PowerShell modules from PowerShell's own folder and Windows' own only. This comes before
# the first command from a module, and runs again in the run as administrator. PowerShell sets
# $PSHOME itself, it is not a variable of yours. PowerShell 7 keeps its basic commands there.
$env:PSModulePath = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell\v1.0\Modules')
$ownModules = [IO.Path]::Combine($PSHOME, 'Modules')
if ($ownModules -ine $env:PSModulePath) { $env:PSModulePath = "$ownModules;$env:PSModulePath" }
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Windows' own folders are asked from Windows, not read from environment variables: a program
# running as you can change those for the programs you start later, also as administrator.
$system = [Environment]::SystemDirectory
# A 32-bit program that starts this gets 32-bit PowerShell, which would look in Program Files
# (x86). Sysnative is the name a 32-bit process has for the 64-bit System32.
$is32on64 = [Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess
if ($is32on64) { $system = [IO.Path]::Combine([IO.Path]::GetDirectoryName($system), 'Sysnative') }
$PowerShell = [IO.Path]::Combine($system, 'WindowsPowerShell\v1.0\powershell.exe')

# The desktop or Start menu folder of all users ($Name is 'Common Desktop' or 'Common
# Programs'), or ''. Read from the machine's part of the registry. Only a plain full path of an
# existing folder counts.
function Get-SharedFolder([string] $Name) {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders')
    if ($null -eq $key) { return '' }
    try {
        $value = $key.GetValue($Name, '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    } finally {
        $key.Dispose()
    }
    if ($value -isnot [string] -or $value -notmatch '^[A-Za-z]:\\[^%]*$' -or -not [IO.Directory]::Exists($value)) { return '' }
    $value
}

# Versions up to 0.9.2 put the desktop shortcut on your own desktop. Deletes it if LinkFuse's
# program folder is gone and the shortcut is as LinkFuse made it: it starts the program that was
# there, with no arguments and no shortcut key. Only for the run without administrator rights.
function Remove-PersonalShortcut([string] $Desktop, [string] $ProgramFiles) {
    if (-not ($Desktop -and $ProgramFiles)) { return }
    $installed = [IO.Path]::Combine($ProgramFiles, 'LinkFuse')
    $own = [IO.Path]::Combine($Desktop, 'LinkFuse.lnk')
    if ([IO.Directory]::Exists($installed) -or -not [IO.File]::Exists($own)) { return }
    $s = (New-Object -ComObject WScript.Shell).CreateShortcut($own)
    $exe = [IO.Path]::Combine($installed, 'linkfuse-gui.exe')
    if ($s.TargetPath -ieq $exe -and -not $s.Arguments -and -not $s.Hotkey) { [IO.File]::Delete($own) }
}

# For a run that was started as administrator, which leaves your own desktop alone: one line
# about the older shortcut there.
function Show-OldShortcut([string] $Desktop) {
    if (-not $Desktop) { return }
    $own = [IO.Path]::Combine($Desktop, 'LinkFuse.lnk')
    if ([IO.File]::Exists($own)) {
        Write-Host "  You can delete the older shortcut on your own desktop by hand: $own"
    }
}

$me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    if ($is32on64) {
        # Go on in the 64-bit PowerShell, in this window. That run asks for administrator rights:
        # the part of Windows that does so is 64-bit and doesn't know the name Sysnative.
        & $PowerShell -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath
        exit $LASTEXITCODE
    }
    # Run again with administrator rights. This window waits, then tidies your own desktop.
    try {
        $other = Start-Process -FilePath $PowerShell -Verb RunAs -PassThru -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-Relaunched')
    } catch {
        Write-Host "Not uninstalled: administrator rights were not given ($($_.Exception.Message))" -ForegroundColor Red
        Read-Host 'Press Enter to close' | Out-Null
        exit
    }
    Write-Host 'The uninstall goes on in the other window.'
    try {
        $other.WaitForExit()
        Remove-PersonalShortcut ([Environment]::GetFolderPath('Desktop')) ([Environment]::GetFolderPath('ProgramFiles'))
    } catch {
        Write-Host 'A LinkFuse icon may be left on your desktop.'
        Read-Host 'Press Enter to close' | Out-Null
    }
    exit
}
if ($is32on64) {
    Write-Host 'Not uninstalled: this is 32-bit PowerShell. Double-click uninstall.cmd from Explorer.' -ForegroundColor Red
    Read-Host 'Press Enter to close' | Out-Null
    exit 1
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
    # The shortcuts of all users. Your own desktop is for the run without administrator rights.
    # One that fails doesn't stop the uninstall.
    foreach ($name in 'Common Desktop', 'Common Programs') {
        try {
            $folder = Get-SharedFolder $name
            if (-not $folder) {
                Write-Host "  Windows did not name the $name folder: the shortcut there was not looked for" -ForegroundColor Yellow
                continue
            }
            $lnk = [IO.Path]::Combine($folder, 'LinkFuse.lnk')
            if (Test-Path -LiteralPath $lnk -PathType Leaf) {
                Remove-Item -LiteralPath $lnk -Force
                Write-Host "  removed $lnk"
            }
        } catch {
            Write-Host "  the shortcut in the $name folder was not removed: $($_.Exception.Message)" -ForegroundColor Yellow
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
    if (-not $Relaunched) { Show-OldShortcut ([Environment]::GetFolderPath('Desktop')) }
    Write-Host ''
    Write-Host 'LinkFuse is uninstalled.' -ForegroundColor Green
} catch {
    Write-Host ''
    Write-Host "Not uninstalled: $($_.Exception.Message)" -ForegroundColor Red
}
Write-Host ''
Read-Host 'Press Enter to close' | Out-Null
