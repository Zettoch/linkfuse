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
    Cargo.toml. It also checks that no source file is newer than the programs: Cargo.toml,
    Cargo.lock, the .rs and Cargo.toml files under crates, and assets\icons. If something is off,
    it shows what and asks before it installs. The answer is no by default.

    After copying, it gives HKLM\SOFTWARE\LinkFuse, where the pairing records are, its own
    permissions: SYSTEM and Administrators can change it, Users can only read it, and the owner
    of a key below it can only read it too. This is done on every install.

    Then it runs the installed linkfuse.exe server confirm. Only if your config file
    has a tunnel pairing without a pairing record (as after an update from 0.6), that shows the
    server and its key's fingerprint and asks "Confirm? (y/N)". The answer is no by default;
    yes saves the record. A record that holds another pairing is never replaced.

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

# The newest build input under the source folder: Cargo.toml, Cargo.lock, every .rs and
# Cargo.toml under crates (build.rs too) and the files in assets\icons. Returns the file, or
# $null if there is none. Links and junctions are not followed, and target is skipped.
# This reads file times only. It runs no other program: this runs as administrator.
function Get-NewestInput([string] $SrcRoot) {
    $best = $null
    $budget = 20000
    $stack = New-Object System.Collections.Generic.Stack[object]
    foreach ($name in @('Cargo.toml', 'Cargo.lock')) {
        $p = Join-Path $SrcRoot $name
        if (Test-Path -LiteralPath $p -PathType Leaf) {
            $f = Get-Item -LiteralPath $p
            if (-not ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                if ($null -eq $best -or $f.LastWriteTimeUtc -gt $best.LastWriteTimeUtc) { $best = $f }
            }
        }
    }
    # Each entry: the folder and what counts in it.
    $icons = Join-Path $SrcRoot 'assets\icons'
    if (Test-Path -LiteralPath $icons -PathType Container) { $stack.Push(@($icons, 'all')) }
    $crates = Join-Path $SrcRoot 'crates'
    if (Test-Path -LiteralPath $crates -PathType Container) { $stack.Push(@($crates, 'rust')) }
    while ($stack.Count -gt 0 -and $budget -gt 0) {
        $dir, $kind = $stack.Pop()
        foreach ($e in (Get-ChildItem -LiteralPath $dir -Force -Attributes '!ReparsePoint')) {
            if (--$budget -le 0) { break }
            if ($e.PSIsContainer) {
                if ($kind -eq 'rust' -and $e.Name -ine 'target') { $stack.Push(@($e.FullName, 'rust')) }
            } elseif ($kind -eq 'all' -or $e.Extension -ieq '.rs' -or $e.Name -ieq 'Cargo.toml') {
                if ($null -eq $best -or $e.LastWriteTimeUtc -gt $best.LastWriteTimeUtc) { $best = $e }
            }
        }
    }
    $best
}

# Prints what is about to be installed (version and build time of each program). With
# $Compare, also compares them with the source folder: the version must be the one in
# Cargo.toml, and no build input may be newer than the program. If something looks wrong,
# prints it and asks; the default answer is no. Returns $true to go on.
function Confirm-Build([string[]] $Exes, [bool] $Compare, [string] $SrcRoot) {
    $wantVersion = $null
    $newest = $null
    if ($Compare) {
        $wantVersion = Get-WorkspaceVersion (Join-Path $SrcRoot 'Cargo.toml')
        $newest = Get-NewestInput $SrcRoot
        if (-not $wantVersion) { Write-Host '  (the version in Cargo.toml was not found: version not checked)' }
        if (-not $newest) { Write-Host '  (no source files were found: build time not checked)' }
    }
    $problems = @()
    $rel = ''
    if ($newest) { $rel = $newest.FullName.Substring($SrcRoot.TrimEnd('\').Length + 1) }
    foreach ($exe in $Exes) {
        $item = Get-Item -LiteralPath $exe
        $name = $item.Name
        $version = [string] $item.VersionInfo.ProductVersion
        $built = $item.LastWriteTimeUtc
        Write-Host ("  {0}: version {1}, built {2}" -f $name, $(if ($version) { $version } else { '(none)' }), $built.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss'))
        if ($wantVersion -and $version -ne $wantVersion) {
            $problems += "$name is version $version, but the source is version $wantVersion."
        }
        if ($newest -and $built -lt $newest.LastWriteTimeUtc) {
            $problems += "$name is older than the source: it was built $($built.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss')), but $rel changed $($newest.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')). Run cargo build --release."
        }
    }
    if ($newest) { Write-Host ("  newest source file: {0}, changed {1}" -f $rel, $newest.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')) }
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
    $go = Confirm-Build $exes $fromRelease $srcRoot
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

    # The pairing records live under HKLM\SOFTWARE\LinkFuse. Give that key its own permissions,
    # not the ones of HKLM\SOFTWARE: SYSTEM and Administrators may change it, Users may only read
    # it, for it and every key below it. Owner: Administrators. Otherwise a Windows setting
    # (objects owned by their creator) could let your own programs change the records. OWNER
    # RIGHTS may only read: a key's owner (you, under that setting) gets no hidden right to change
    # its permissions. Set on every install, also when the key is already there. In the 64-bit
    # view, the one LinkFuse reads. If this fails, the records still work as before.
    $hklm = $null
    $key = $null
    $stage = ''
    try {
        $view = [Microsoft.Win32.RegistryView]::Registry64
        $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
        $check = [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree
        $hklm.CreateSubKey('SOFTWARE\LinkFuse', $check).Dispose()
        # Opened again with the rights to change its permissions and owner.
        $open = [Security.AccessControl.RegistryRights]'ReadKey, ChangePermissions, TakeOwnership'
        $key = $hklm.OpenSubKey('SOFTWARE\LinkFuse', $check, $open)
        if ($null -eq $key) { throw 'the key was not found after it was made' }
        $sid = {
            param($type)
            New-Object Security.Principal.SecurityIdentifier ([Security.Principal.WellKnownSidType]$type, $null)
        }
        $admins = & $sid 'BuiltinAdministratorsSid'
        $acl = New-Object Security.AccessControl.RegistrySecurity
        # Protected: no permissions inherited from HKLM\SOFTWARE.
        $acl.SetAccessRuleProtection($true, $false)
        $acl.SetOwner($admins)
        $full = [Security.AccessControl.RegistryRights]::FullControl
        $read = [Security.AccessControl.RegistryRights]::ReadKey
        # OWNER RIGHTS (S-1-3-4) has no WellKnownSidType name.
        $ownerRights = New-Object Security.Principal.SecurityIdentifier 'S-1-3-4'
        $rules = @(
            @((& $sid 'LocalSystemSid'), $full),
            @($admins, $full),
            @((& $sid 'BuiltinUsersSid'), $read),
            @($ownerRights, $read)
        )
        foreach ($rule in $rules) {
            # For this key and every key below it.
            $acl.AddAccessRule((New-Object Security.AccessControl.RegistryAccessRule ($rule[0], $rule[1],
                [Security.AccessControl.InheritanceFlags]::ContainerInherit,
                [Security.AccessControl.PropagationFlags]::None,
                [Security.AccessControl.AccessControlType]::Allow)))
        }
        $stage = 'set'
        $key.SetAccessControl($acl)
        Write-Host '  pairing records: only administrators can change HKLM\SOFTWARE\LinkFuse'
    } catch {
        $why = $_.Exception.Message
        # Did the key itself get the permissions, and only passing them to the keys below fail?
        $keyDone = $false
        if ($stage -eq 'set' -and $key) {
            try {
                $now = $key.GetAccessControl([Security.AccessControl.AccessControlSections]::Access)
                $count = $now.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]).Count
                $keyDone = $now.AreAccessRulesProtected -and $count -eq $rules.Count
            } catch { $keyDone = $false }
        }
        if ($keyDone) {
            Write-Host "  The permissions of HKLM\SOFTWARE\LinkFuse were set, but passing them to the keys" -ForegroundColor Yellow
            Write-Host "  below it failed ($why)." -ForegroundColor Yellow
            Write-Host '  A record that was there before may keep its old permissions.' -ForegroundColor Yellow
        } else {
            Write-Host "  The permissions of HKLM\SOFTWARE\LinkFuse could not be set ($why)." -ForegroundColor Yellow
        }
        Write-Host '  The pairing records still work.' -ForegroundColor Yellow
    } finally {
        if ($key) { $key.Dispose() }
        if ($hklm) { $hklm.Dispose() }
    }

    # A pairing made with 0.6 has no pairing record yet, and the tunnel stays off without one.
    # The installed linkfuse.exe (64-bit, so it uses the registry view LinkFuse reads) looks at
    # your config file where LinkFuse finds it. Only when it is paired and has no record yet, it
    # shows the server and key fingerprint and asks you; the answer is no by default. Otherwise
    # it only says why there is nothing to confirm. It never replaces a record that holds
    # another pairing. Its output isn't captured, so its question shows here.
    Write-Host ''
    Write-Host 'Tunnel pairing:'
    $cli = Join-Path $Dest 'linkfuse.exe'
    $code = 1
    # An error from it comes on stderr; Windows PowerShell must not stop at that.
    $ErrorActionPreference = 'Continue'
    try {
        & $cli server confirm
        $code = $LASTEXITCODE
    } catch {
        Write-Host "  Could not run linkfuse.exe: $($_.Exception.Message)"
    } finally {
        $ErrorActionPreference = 'Stop'
    }
    if ($code -ne 0) {
        Write-Host '  The pairing was not confirmed. See Settings > Tunnel in LinkFuse.' -ForegroundColor Yellow
    }
    Write-Host ''
    Write-Host "LinkFuse is installed in $Dest. Open it from the desktop or the Start menu." -ForegroundColor Green
} catch {
    Write-Host ''
    Write-Host "Not installed: $($_.Exception.Message)" -ForegroundColor Red
}
Write-Host ''
Read-Host 'Press Enter to close' | Out-Null
