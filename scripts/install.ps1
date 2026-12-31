<#
.SYNOPSIS
    Installs LinkFuse into C:\Program Files\LinkFuse, with shortcuts on the desktop and in the
    Start menu (for all users) that start it as administrator. A shortcut that version 0.9.2 or
    older put on your own desktop is deleted after the new one is there.

.DESCRIPTION
    Takes linkfuse-gui.exe, linkfuse.exe, wintun.dll and Wintun's licence from the folder this
    script is in or, in the LinkFuse source folder, from target\release and third_party\wintun.
    wintun.dll must be the WireGuard-signed 0.14.1 build; its SHA-256 is checked. Asks for
    administrator rights (a UAC prompt). To update, quit LinkFuse first, then run it again: your
    settings stay where they are.

    When the programs come from target\release, it first compares their version with the one in
    Cargo.toml. It also checks that no file a program was built from is newer than the program.
    Cargo lists those files in target\release\<program>.d; a test, the server or icongen are not
    in that list. If that list can't be used, it checks every source file instead: Cargo.toml,
    Cargo.lock, the .rs and Cargo.toml files under crates, and assets\icons. It says which check
    ran. If something is off, it shows what and asks before it installs. The answer is no by
    default.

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

.PARAMETER Relaunched
    Set by the script itself when it starts itself again as administrator.
#>
param([switch] $CheckOnly, [switch] $Relaunched)
# Load PowerShell modules from PowerShell's own folder and Windows' own only. This comes before
# the first command from a module, and runs again in the run as administrator. PowerShell sets
# $PSHOME itself, it is not a variable of yours. PowerShell 7 keeps its basic commands there.
$env:PSModulePath = [IO.Path]::Combine([Environment]::SystemDirectory, 'WindowsPowerShell\v1.0\Modules')
$ownModules = [IO.Path]::Combine($PSHOME, 'Modules')
if ($ownModules -ine $env:PSModulePath) { $env:PSModulePath = "$ownModules;$env:PSModulePath" }
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$WintunSha256 = 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
# Windows' own folders are asked from Windows, not read from environment variables: a program
# running as you can change those for the programs you start later, also as administrator.
$system = [Environment]::SystemDirectory
# A 32-bit program that starts this gets 32-bit PowerShell, which would install into Program
# Files (x86). Sysnative is the name a 32-bit process has for the 64-bit System32.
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

# Whether your own desktop is the one of all users: the same folder, or, through a junction,
# the same LinkFuse.lnk.
function Test-SameDesktop([string] $Desktop, [string] $SharedDesktop) {
    if ([IO.Path]::GetFullPath($Desktop).TrimEnd('\') -ieq [IO.Path]::GetFullPath($SharedDesktop).TrimEnd('\')) { return $true }
    $own = [IO.Path]::Combine($Desktop, 'LinkFuse.lnk')
    $shared = [IO.Path]::Combine($SharedDesktop, 'LinkFuse.lnk')
    [IO.File]::Exists($own) -and [IO.File]::Exists($shared) -and
        [IO.File]::GetCreationTimeUtc($own) -eq [IO.File]::GetCreationTimeUtc($shared) -and
        [IO.File]::GetLastWriteTimeUtc($own) -eq [IO.File]::GetLastWriteTimeUtc($shared)
}

# Whether a shortcut is there and complete: without its "run as administrator" flag (0x20 of byte
# 0x15 in the file, SLDF_RUNAS_USER) it is not.
function Test-CompleteShortcut([string] $Path) {
    if (-not [IO.File]::Exists($Path)) { return $false }
    $bytes = [IO.File]::ReadAllBytes($Path)
    $bytes.Length -gt 0x15 -and [bool]($bytes[0x15] -band 0x20)
}

# Versions up to 0.9.2 put the desktop shortcut on your own desktop; it is now on the desktop of
# all users. Deletes your own one if the shared one is complete and yours is as LinkFuse made it:
# it starts the installed program, with no arguments and no shortcut key. Only for the run
# without administrator rights.
function Remove-PersonalShortcut([string] $Desktop, [string] $SharedDesktop, [string] $ProgramFiles) {
    if (-not ($Desktop -and $SharedDesktop -and $ProgramFiles)) { return }
    if (Test-SameDesktop $Desktop $SharedDesktop) { return }
    $own = [IO.Path]::Combine($Desktop, 'LinkFuse.lnk')
    if (-not [IO.File]::Exists($own)) { return }
    if (-not (Test-CompleteShortcut ([IO.Path]::Combine($SharedDesktop, 'LinkFuse.lnk')))) { return }
    $s = (New-Object -ComObject WScript.Shell).CreateShortcut($own)
    $exe = [IO.Path]::Combine($ProgramFiles, 'LinkFuse\linkfuse-gui.exe')
    if ($s.TargetPath -ieq $exe -and -not $s.Arguments -and -not $s.Hotkey) { [IO.File]::Delete($own) }
}

# For a run that was started as administrator, which leaves your own desktop alone: one line
# about the older shortcut there, if it is there and the shared one is complete.
function Show-OldShortcut([string] $Desktop, [string] $SharedDesktop) {
    if (-not ($Desktop -and $SharedDesktop)) { return }
    if (Test-SameDesktop $Desktop $SharedDesktop) { return }
    $own = [IO.Path]::Combine($Desktop, 'LinkFuse.lnk')
    if ([IO.File]::Exists($own) -and (Test-CompleteShortcut ([IO.Path]::Combine($SharedDesktop, 'LinkFuse.lnk')))) {
        Write-Host "  You can delete the older shortcut on your own desktop by hand: $own"
    }
}

$me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $CheckOnly -and -not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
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
        Write-Host "Not installed: administrator rights were not given ($($_.Exception.Message))" -ForegroundColor Red
        Read-Host 'Press Enter to close' | Out-Null
        exit
    }
    Write-Host 'The install goes on in the other window.'
    try {
        $other.WaitForExit()
        Remove-PersonalShortcut ([Environment]::GetFolderPath('Desktop')) (Get-SharedFolder 'Common Desktop') ([Environment]::GetFolderPath('ProgramFiles'))
    } catch {
        Write-Host 'Your desktop may now show two LinkFuse icons.'
        Read-Host 'Press Enter to close' | Out-Null
    }
    exit
}
if (-not $CheckOnly -and $is32on64) {
    Write-Host 'Not installed: this is 32-bit PowerShell. Double-click install.cmd from Explorer.' -ForegroundColor Red
    Read-Host 'Press Enter to close' | Out-Null
    exit 1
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

# Limits for reading cargo's list of a program's files (target\release\<program>.d): its size,
# and how many files it may list. Today it is about 5 KB with about 90 files.
$DepInfoMaxBytes = 256KB
$DepInfoMaxFiles = 5000
# How many entries the scan of every source file looks at, at most.
$ScanLimit = 20000

# An error's own message, without PowerShell's "Exception calling ..." around it.
function Get-ErrorText($Record) {
    $e = $Record.Exception
    if ($e -is [Management.Automation.MethodInvocationException] -and $e.InnerException) { $e = $e.InnerException }
    $e.Message
}

# Whether this file or folder is itself a link (a junction, symbolic link or other reparse point).
function Test-IsLink([string] $Path) {
    [bool]((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)
}

# Whether $Path, or a folder on the way to it from the source folder, is a link. $Prefix is the
# source folder with a backslash at the end, and $Path must be below it. Returns $true or
# $false, or $null when one of them is not there. Looks from the top down, so nothing below a
# link is looked at. $Seen keeps the answers for folders already looked at.
function Test-LinkBelow([string] $Prefix, [string] $Path, [hashtable] $Seen) {
    $chain = New-Object System.Collections.Generic.List[string]
    $p = $Path
    while ($p -and $p.Length -gt $Prefix.Length -and $p.StartsWith($Prefix, [StringComparison]::OrdinalIgnoreCase)) {
        $chain.Add($p)
        $p = [IO.Path]::GetDirectoryName($p)
    }
    for ($i = $chain.Count - 1; $i -ge 0; $i--) {
        $c = $chain[$i]
        if (-not $Seen.ContainsKey($c)) {
            if (-not ([IO.File]::Exists($c) -or [IO.Directory]::Exists($c))) {
                $Seen[$c] = 'gone'
            } elseif ([IO.File]::GetAttributes($c) -band [IO.FileAttributes]::ReparsePoint) {
                $Seen[$c] = 'link'
            } else {
                $Seen[$c] = 'ok'
            }
        }
        if ($Seen[$c] -eq 'gone') { return $null }
        if ($Seen[$c] -eq 'link') { return $true }
    }
    $false
}

# The files cargo built a program from, from its dep-info file $DepFile. That file is one line:
# "<program>: <file> <file> ...", with a space in a path written as "\ ". It is read strictly:
# at most $DepInfoMaxBytes, one line, about $Program, every file a full path below the source
# folder, and no file or folder on the way to it a link. Returns @{ Why; Count; Newest; Gone }.
# Why says why the list can't be used ($null when it can). Count is how many files it lists,
# Newest the newest of them, and Gone the first one that is not there any more. A listed
# folder (a build script may list one) counts with its own time.
# This reads only the list and file times.
function Read-DepInfo([string] $DepFile, [string] $Program, [string] $SrcRoot) {
    $out = @{ Why = $null; Count = 0; Newest = $null; Gone = $null }
    $name = [IO.Path]::GetFileName($DepFile)
    try {
        $prefix = [IO.Path]::GetFullPath($SrcRoot).TrimEnd('\') + '\'
        $seen = @{}
        # This link check is not a security boundary: the source folder must be trusted anyway.
        $link = Test-LinkBelow $prefix ([IO.Path]::GetFullPath($DepFile)) $seen
        if ($null -eq $link) { $out.Why = "$name is missing"; return $out }
        if ($link) { $out.Why = "$name, or a folder it is in, is a link"; return $out }
        if ((New-Object IO.FileInfo $DepFile).Length -gt $DepInfoMaxBytes) {
            $out.Why = "$name is too big"
            return $out
        }
        # Read at most one byte more than the limit, also if the file grew since.
        $buf = New-Object byte[] ($DepInfoMaxBytes + 1)
        $n = 0
        $stream = [IO.File]::Open($DepFile, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        try {
            while ($n -lt $buf.Length) {
                $got = $stream.Read($buf, $n, $buf.Length - $n)
                if ($got -le 0) { break }
                $n += $got
            }
        } finally {
            $stream.Dispose()
        }
        if ($n -gt $DepInfoMaxBytes) { $out.Why = "$name is too big"; return $out }
        # Text that is not valid UTF-8 stops the reading.
        $utf8 = New-Object Text.UTF8Encoding -ArgumentList $false, $true
        $text = $utf8.GetString($buf, 0, $n)
        if ($text.EndsWith("`r`n")) { $text = $text.Substring(0, $text.Length - 2) }
        elseif ($text.EndsWith("`n")) { $text = $text.Substring(0, $text.Length - 1) }
        if ($text.IndexOfAny([char[]] @("`r", "`n")) -ge 0) { $out.Why = "$name has more than one line"; return $out }
        $head = $Program.Replace(' ', '\ ') + ':'
        if (-not $text.StartsWith($head, [StringComparison]::OrdinalIgnoreCase)) {
            $out.Why = "$name is not about $([IO.Path]::GetFileName($Program))"
            return $out
        }
        $rest = $text.Substring($head.Length)
        # "|" can't be in a Windows path, so it stands for an escaped space while splitting.
        if ($rest.Contains('|') -or -not $rest.StartsWith(' ')) {
            $out.Why = "$name has an unexpected form"
            return $out
        }
        $entries = $rest.Substring(1).Replace('\ ', '|').Split(' ')
        if ($entries.Count -gt $DepInfoMaxFiles) { $out.Why = "$name lists too many files"; return $out }
        foreach ($entry in $entries) {
            $p = $entry.Replace('|', ' ')
            # A full path on a drive: no relative path, \\server or \\?\ path, or stream name.
            if ($p -notmatch '^[A-Za-z]:\\[^:*?"<>|\x00-\x1f]+$') {
                $out.Why = "$name lists a file that is not a full path"
                return $out
            }
            $full = [IO.Path]::GetFullPath($p)
            if (-not $full.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
                $out.Why = "$name lists a file outside the source folder"
                return $out
            }
            $link = Test-LinkBelow $prefix $full $seen
            if ($link) { $out.Why = "$name lists a file that is a link, or is in a linked folder"; return $out }
            $f = New-Object IO.FileInfo $full
            if (-not $f.Exists) {
                $d = New-Object IO.DirectoryInfo $full
                if ($d.Exists) { $f = $d }
            }
            if ($null -eq $link -or -not $f.Exists) {
                if ($null -eq $out.Gone) { $out.Gone = $full }
                continue
            }
            if ($null -eq $out.Newest -or $f.LastWriteTimeUtc -gt $out.Newest.LastWriteTimeUtc) { $out.Newest = $f }
        }
        $out.Count = $entries.Count
    } catch {
        $out.Why = "$name could not be read ($(Get-ErrorText $_))"
    }
    $out
}

# The newest build input under the source folder: Cargo.toml, Cargo.lock, every .rs and
# Cargo.toml under crates (build.rs too) and the files in assets\icons. The fallback when
# cargo's list can't be used. Returns @{ Newest; Notes; Why }: Newest is the file ($null if
# there is none), Notes are things to say, and Why says why nothing could be checked ($null
# if it could). Links and junctions are not followed, also not as crates or assets\icons, and
# target is skipped. This reads file times only. It runs no other program: this runs as
# administrator.
function Get-NewestInput([string] $SrcRoot) {
    $out = @{ Newest = $null; Notes = @(); Why = $null }
    $best = $null
    $budget = $ScanLimit
    $stack = New-Object System.Collections.Generic.Stack[object]
    try {
        foreach ($name in @('Cargo.toml', 'Cargo.lock')) {
            $p = Join-Path $SrcRoot $name
            if (Test-Path -LiteralPath $p -PathType Leaf) {
                $f = Get-Item -LiteralPath $p -Force
                if (-not ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                    if ($null -eq $best -or $f.LastWriteTimeUtc -gt $best.LastWriteTimeUtc) { $best = $f }
                }
            }
        }
        # Each entry: the folder and what counts in it.
        $icons = Join-Path $SrcRoot 'assets\icons'
        if (Test-Path -LiteralPath $icons -PathType Container) {
            if ((Test-IsLink (Join-Path $SrcRoot 'assets')) -or (Test-IsLink $icons)) {
                $out.Notes += 'assets\icons is a link to another folder: its files are not checked'
            } else {
                $stack.Push(@($icons, 'all'))
            }
        }
        $crates = Join-Path $SrcRoot 'crates'
        if (Test-Path -LiteralPath $crates -PathType Container) {
            if (Test-IsLink $crates) {
                $out.Notes += 'crates is a link to another folder: its files are not checked'
            } else {
                $stack.Push(@($crates, 'rust'))
            }
        }
        while ($stack.Count -gt 0 -and $budget -gt 0) {
            $dir, $kind = $stack.Pop()
            foreach ($e in (Get-ChildItem -LiteralPath $dir -Force -Attributes '!ReparsePoint' -ErrorAction Stop)) {
                if (--$budget -le 0) { break }
                if ($e.PSIsContainer) {
                    if ($kind -eq 'rust' -and $e.Name -ine 'target') { $stack.Push(@($e.FullName, 'rust')) }
                } elseif ($kind -eq 'all' -or $e.Extension -ieq '.rs' -or $e.Name -ieq 'Cargo.toml') {
                    if ($null -eq $best -or $e.LastWriteTimeUtc -gt $best.LastWriteTimeUtc) { $best = $e }
                }
            }
        }
    } catch {
        $out.Why = "a source folder could not be read ($(Get-ErrorText $_))"
        return $out
    }
    if ($budget -le 0) { $out.Notes += "the scan stopped after $ScanLimit entries: later files are not checked" }
    $out.Newest = $best
    $out
}

# A file's path below the source folder (its full path if it is not below it).
function Get-RelPath([string] $SrcRoot, [string] $Path) {
    $prefix = $SrcRoot.TrimEnd('\') + '\'
    if ($Path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { return $Path.Substring($prefix.Length) }
    $Path
}

# A time as local time, the way this script prints it.
function Format-Time([datetime] $Utc) { $Utc.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss') }

# Prints what is about to be installed (version and build time of each program). With
# $Compare, also compares them with the source folder: the version must be the one in
# Cargo.toml, and no file the program was built from may be newer than it. Those files come
# from cargo's list in $ReleaseDir (<program>.d); if it can't be used, every source file is
# checked instead. It says which check ran. If something looks wrong, prints it and asks; the
# default answer is no. Returns $true to go on.
function Confirm-Build([string[]] $Exes, [bool] $Compare, [string] $SrcRoot, [string] $ReleaseDir) {
    $wantVersion = $null
    if ($Compare) {
        $wantVersion = Get-WorkspaceVersion (Join-Path $SrcRoot 'Cargo.toml')
        if (-not $wantVersion) { Write-Host '  (the version in Cargo.toml was not found: version not checked)' }
    }
    $scan = $null
    $problems = @()
    foreach ($exe in $Exes) {
        $item = Get-Item -LiteralPath $exe
        $name = $item.Name
        $version = [string] $item.VersionInfo.ProductVersion
        $built = $item.LastWriteTimeUtc
        $shown = $(if ($version) { $version } else { '(none)' })
        Write-Host ("  {0}: version {1}, built {2}" -f $name, $shown, (Format-Time $built))
        if ($wantVersion -and $version -ne $wantVersion) {
            $problems += "$name is version $version, but the source is version $wantVersion."
        }
        if (-not $Compare) { continue }
        $depFile = Join-Path $ReleaseDir ($item.BaseName + '.d')
        $deps = Read-DepInfo $depFile (Join-Path $ReleaseDir $name) $SrcRoot
        $newest = $null
        if ($null -eq $deps.Why) {
            Write-Host "    checked against the $($deps.Count) files cargo built it from ($($item.BaseName).d)"
            if ($deps.Gone) {
                $problems += "$name was built from $(Get-RelPath $SrcRoot $deps.Gone), which is not there any more." +
                    ' Run cargo build --release.'
            }
            $newest = $deps.Newest
            $what = 'newest of them'
        } else {
            Write-Host "    $($deps.Why): checked against every source file instead"
            if ($null -eq $scan) {
                $scan = Get-NewestInput $SrcRoot
                foreach ($note in $scan.Notes) { Write-Host "    ($note)" }
            }
            if ($scan.Why) {
                Write-Host "    $($scan.Why): build time not checked"
            } elseif (-not $scan.Newest) {
                Write-Host '    (no source files were found: build time not checked)'
            }
            $newest = $scan.Newest
            $what = 'newest source file'
        }
        if ($newest) {
            $rel = Get-RelPath $SrcRoot $newest.FullName
            Write-Host ("    {0}: {1}, changed {2}" -f $what, $rel, (Format-Time $newest.LastWriteTimeUtc))
            if ($built -lt $newest.LastWriteTimeUtc) {
                $problems += "$name is older than the source: it was built $(Format-Time $built)," +
                    " but $rel changed $(Format-Time $newest.LastWriteTimeUtc). Run cargo build --release."
            }
        }
    }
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
        'LICENSE-MIT'        = @('LICENSE-MIT', '..\LICENSE-MIT')
        'LICENSE-APACHE'     = @('LICENSE-APACHE', '..\LICENSE-APACHE')
        # Only a download has this one.
        'THIRD-PARTY-LICENSES.txt' = @('THIRD-PARTY-LICENSES.txt')
    }
    $optional = @('linkfuse.png', 'LICENSE-MIT', 'LICENSE-APACHE', 'THIRD-PARTY-LICENSES.txt')
    $files = [ordered]@{}
    foreach ($name in $wanted.Keys) {
        $found = Find-File $wanted[$name]
        if (-not $found -and $name -notin $optional) {
            $inSource = Test-Path -LiteralPath (Join-Path $PSScriptRoot '..\Cargo.toml') -PathType Leaf
            if (-not $inSource) {
                # A download folder: the zip holds every file.
                throw "$name is missing from this folder. Extract the whole zip again. If it is still missing, your antivirus may have removed it while unpacking."
            }
            if ($name -like '*.exe') {
                throw "$name was not found: this is LinkFuse's source code, not the ready-made download, and it is not built yet. Download linkfuse-<version>-windows-x64.zip from https://github.com/Zettoch/linkfuse/releases (not 'Source code'), or build it first (cargo build --release)."
            }
            throw "$name was not found next to this script or in the LinkFuse folder. For wintun.dll and its licence, download wintun-0.14.1.zip from https://www.wintun.net and put wintun\bin\amd64\wintun.dll (and LICENSE.txt, as WINTUN-LICENSE.txt) next to this script."
        }
        if ($found) { $files[$name] = $found }
    }

    # Say what is installed. A build taken from target\release is checked against the source;
    # a release folder (programs next to this script) is not.
    $srcRoot = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
    $releaseDir = [IO.Path]::GetFullPath((Join-Path $srcRoot 'target\release'))
    $exes = @($files['linkfuse-gui.exe'], $files['linkfuse.exe'])
    $guiDir = Split-Path -Parent $exes[0]
    $cliDir = Split-Path -Parent $exes[1]
    $fromRelease = ($guiDir -ieq $releaseDir) -or ($cliDir -ieq $releaseDir)
    if ($guiDir -ine $cliDir) {
        # One program next to this script and one from target\release: likely not one build.
        $note = "  Note: linkfuse-gui.exe is taken from $guiDir, but linkfuse.exe from $cliDir."
        Write-Host $note -ForegroundColor Yellow
        Write-Host '  They may not be from the same build. Both are checked against the source.' -ForegroundColor Yellow
    }
    $go = Confirm-Build $exes $fromRelease $srcRoot $releaseDir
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

    # Shortcuts that start LinkFuse as administrator (whole-system mode needs it). Both go in
    # folders of all users, where only administrators can make files. One that fails doesn't
    # stop the install.
    $exe = Join-Path $Dest 'linkfuse-gui.exe'
    $openFrom = @()
    foreach ($place in @(
            @{ Folder = 'Common Desktop'; In = 'the desktop folder'; From = 'the desktop' },
            @{ Folder = 'Common Programs'; In = 'the Start menu'; From = 'the Start menu' })) {
        # A shortcut that was not there before and is not complete yet.
        $half = $null
        try {
            $folder = Get-SharedFolder $place.Folder
            if (-not $folder) { throw 'Windows did not say where that folder is.' }
            $lnk = [IO.Path]::Combine($folder, 'LinkFuse.lnk')
            $wasThere = [IO.File]::Exists($lnk)
            $shell = New-Object -ComObject WScript.Shell
            $s = $shell.CreateShortcut($lnk)
            $s.TargetPath = $exe
            $s.WorkingDirectory = $Dest
            $s.IconLocation = "$exe,0"
            $s.Description = 'Combine your internet connections'
            if (-not $wasThere) { $half = $lnk }
            $s.Save()
            # "Run as administrator" is flag 0x20 of byte 0x15 in a shortcut file (SLDF_RUNAS_USER).
            # Save() keeps it in a shortcut that already had it.
            $bytes = [IO.File]::ReadAllBytes($lnk)
            if (-not ($bytes[0x15] -band 0x20)) {
                $bytes[0x15] = $bytes[0x15] -bor 0x20
                [IO.File]::WriteAllBytes($lnk, $bytes)
            }
            $half = $null
            Write-Host "  shortcut $lnk"
            $openFrom += $place.From
        } catch {
            Write-Host "  the shortcut in $($place.In) was not made or renewed: $(Get-ErrorText $_)" -ForegroundColor Yellow
            # Without the flag it would not do its job, and it would count as the new one.
            if ($half -and [IO.File]::Exists($half)) {
                try { [IO.File]::Delete($half) } catch { Write-Host "  delete the incomplete $half by hand" -ForegroundColor Yellow }
            }
        }
    }
    if (-not $Relaunched) {
        # Only a hint: the install goes on if the folders can't be looked at.
        try { Show-OldShortcut ([Environment]::GetFolderPath('Desktop')) (Get-SharedFolder 'Common Desktop') } catch { }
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
    $how = if ($openFrom.Count) { "from $($openFrom -join ' or ')" } else { "with $exe" }
    Write-Host "LinkFuse is installed in $Dest. Open it $how." -ForegroundColor Green
} catch {
    Write-Host ''
    Write-Host "Not installed: $($_.Exception.Message)" -ForegroundColor Red
    # The release workflow runs -CheckOnly: a failure must fail its step.
    if ($CheckOnly) { exit 1 }
}
Write-Host ''
Read-Host 'Press Enter to close' | Out-Null
