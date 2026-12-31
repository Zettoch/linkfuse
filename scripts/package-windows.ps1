<#
.SYNOPSIS
    Packs the built Windows programs into the zip that people download.

.DESCRIPTION
    Builds nothing. Takes linkfuse-gui.exe and linkfuse.exe, Wintun's DLL and licence, and the
    licence texts of the crates (see about.toml), adds the install and uninstall scripts, and
    writes linkfuse-<version>-windows-x64.zip with one folder of that name inside. Its path is
    the last line of the output.

    It refuses programs of another version than Cargo.toml, a wintun.dll or licence that isn't
    the official 0.14.1 one, programs that need Microsoft's Visual C++ runtime or take their DLLs
    from other places than Windows' system folder (see .cargo\config.toml and the build.rs of
    both programs), and programs that hold a folder of a Windows user. A program built on
    somebody's own PC holds that PC's user name several hundred times, so only builds from
    GitHub's machines (user runneradmin) go into a download.

.PARAMETER Programs
    The folder with the two programs (target\release).

.PARAMETER Wintun
    The folder with wintun.dll and LICENSE.txt, from wintun-0.14.1.zip (https://www.wintun.net).

.PARAMETER Licenses
    The licence texts of the crates.

.PARAMETER Out
    The folder the zip is written to.

.PARAMETER Trial
    For trying this on your own PC: packs programs that hold a user's folder too, and names the
    zip linkfuse-<version>-trial-not-for-release.zip. Don't give that zip to anyone.
#>
param(
    [Parameter(Mandatory = $true)] [string] $Programs,
    [Parameter(Mandatory = $true)] [string] $Wintun,
    [Parameter(Mandatory = $true)] [string] $Licenses,
    [Parameter(Mandatory = $true)] [string] $Out,
    [switch] $Trial
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# The same wintun.dll as install.ps1 and crates/linkfuse-tun/src/dll.rs ask for.
$WintunSha256 = 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
$WintunLicenseSha256 = '183adac21e7d96c508c8fd34d394b7b6708bc81564ad1bad61ab66143a008cd2'
# The Windows user of GitHub's build machines.
$BuildUser = 'runneradmin'

# The version in [workspace.package] of the root Cargo.toml.
function Get-WorkspaceVersion([string] $CargoToml) {
    $inSection = $false
    foreach ($line in (Get-Content -LiteralPath $CargoToml -TotalCount 200)) {
        if ($line -match '^\s*\[(.+?)\]\s*$') { $inSection = ($Matches[1] -eq 'workspace.package'); continue }
        if ($inSection -and $line -match '^\s*version\s*=\s*"([0-9A-Za-z.+-]+)"') { return $Matches[1] }
    }
    throw "found no version in $CargoToml."
}

function Get-Sha256([string] $Path) {
    (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

# The names of the Windows users whose folders a program names, other than GitHub's.
function Get-UserNames([string] $Path) {
    $text = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes($Path))
    $found = [regex]::Matches($text, '(?i)[\\/]Users[\\/]([^\\/:*?"<>|\x00-\x1f]{1,64})[\\/]')
    @($found | ForEach-Object { $_.Groups[1].Value } | Where-Object { $_ -ine $BuildUser } | Sort-Object -Unique)
}

# What an x64 program says about the DLLs Windows loads for it: Names, the DLLs in its import and
# delay-import tables, and LoadFlags, where Windows looks for them. Stops at anything unexpected;
# reading past the end of the file is an error too.
function Get-DllUse([string] $Path) {
    $bytes = [IO.File]::ReadAllBytes($Path)
    function U16([long] $at) { [long] [BitConverter]::ToUInt16($bytes, $at) }
    function U32([long] $at) { [long] [BitConverter]::ToUInt32($bytes, $at) }

    $pe = U32 0x3C
    if ((U16 0) -ne 0x5A4D -or (U32 $pe) -ne 0x4550) { throw "$Path is not a Windows program." }
    $optional = $pe + 24
    # 0x8664 is x64, 0x20B a 64-bit program.
    if ((U16 ($pe + 4)) -ne 0x8664 -or (U16 $optional) -ne 0x20B) { throw "$Path is not an x64 program." }
    # The numbers of the tables: 1 imports, 10 load configuration, 13 delay imports.
    if ((U32 ($optional + 108)) -ne 16) { throw "$Path has an unexpected header." }
    $sections = $optional + (U16 ($pe + 20))
    $sectionCount = U16 ($pe + 6)

    # Where in the file the byte is that Windows loads at $address.
    function Find-Offset([long] $address) {
        for ($i = 0; $i -lt $sectionCount; $i++) {
            $section = $sections + 40 * $i
            $from = $address - (U32 ($section + 12))
            if ($from -ge 0 -and $from -lt (U32 ($section + 16))) { return (U32 ($section + 20)) + $from }
        }
        throw "$Path names a place that is not in the file."
    }
    # The names in the table $number: entries of $size bytes, each with the name's address at $nameAt.
    function Read-Names([int] $number, [int] $size, [int] $nameAt) {
        $address = U32 ($optional + 112 + 8 * $number)
        if ($address -eq 0) { return }
        $table = Find-Offset $address
        for ($i = 0; $i -lt 1000; $i++) {
            $name = U32 ($table + $size * $i + $nameAt)
            if ($name -eq 0) { return }
            $start = Find-Offset $name
            $end = [Array]::IndexOf($bytes, [byte] 0, [int] $start, 260)
            if ($end -le $start) { throw "$Path has a DLL name that can't be read." }
            [Text.Encoding]::ASCII.GetString($bytes, $start, $end - $start)
        }
        throw "$Path has a list of DLLs without an end."
    }

    $names = @(Read-Names 1 20 12) + @(Read-Names 13 32 4)
    if ($names.Count -eq 0) { throw "$Path names no DLLs." }
    $flags = 0
    $config = U32 ($optional + 112 + 8 * 10)
    if ($config -ne 0) {
        $config = Find-Offset $config
        # DependentLoadFlags, if the table is long enough to have it.
        if ((U32 $config) -ge 80) { $flags = U16 ($config + 78) }
    }
    [pscustomobject] @{ Names = $names; LoadFlags = $flags }
}

$stage = $null
try {
    $repo = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
    $version = Get-WorkspaceVersion (Join-Path $repo 'Cargo.toml')
    $files = [ordered]@{
        'linkfuse-gui.exe'         = Join-Path $Programs 'linkfuse-gui.exe'
        'linkfuse.exe'             = Join-Path $Programs 'linkfuse.exe'
        'wintun.dll'               = Join-Path $Wintun 'wintun.dll'
        'WINTUN-LICENSE.txt'       = Join-Path $Wintun 'LICENSE.txt'
        'linkfuse.png'             = Join-Path $repo 'assets\icons\linkfuse-256.png'
        'install.cmd'              = Join-Path $PSScriptRoot 'install.cmd'
        'install.ps1'              = Join-Path $PSScriptRoot 'install.ps1'
        'uninstall.cmd'            = Join-Path $PSScriptRoot 'uninstall.cmd'
        'uninstall.ps1'            = Join-Path $PSScriptRoot 'uninstall.ps1'
        'LICENSE-MIT'              = Join-Path $repo 'LICENSE-MIT'
        'LICENSE-APACHE'           = Join-Path $repo 'LICENSE-APACHE'
        'THIRD-PARTY-LICENSES.txt' = $Licenses
        'README.txt'               = Join-Path $PSScriptRoot 'README-windows.txt'
    }
    foreach ($path in $files.Values) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "$path is missing." }
        $item = Get-Item -LiteralPath $path -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$path is a link." }
        if ($item.Length -eq 0) { throw "$path is empty." }
    }

    # Everything is copied first, and the copies are checked: what is checked is what is packed.
    $name = "linkfuse-$version-windows-x64"
    if ($Trial) { $name = "linkfuse-$version-trial-not-for-release" }
    $stage = Join-Path ([IO.Path]::GetTempPath()) ('linkfuse-package-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $stage | Out-Null
    foreach ($entry in $files.Keys) {
        Copy-Item -LiteralPath $files[$entry] -Destination (Join-Path $stage $entry)
    }

    foreach ($program in 'linkfuse-gui.exe', 'linkfuse.exe') {
        $copy = Join-Path $stage $program
        $got = [string] (Get-Item -LiteralPath $copy).VersionInfo.ProductVersion
        if ($got -ne $version) { throw "$program is version '$got', but Cargo.toml says version $version." }
        $dlls = Get-DllUse $copy
        # ucrtbase.dll isn't one of them: it is a part of Windows, and hardening.rs uses it.
        $runtime = @($dlls.Names | Where-Object { $_ -match '^(vcruntime|msvcp|concrt|vcomp|mfc|api-ms-win-crt-|ucrtbased\.dll$)' } | Sort-Object -Unique)
        if ($runtime.Count -gt 0) {
            throw "$program needs Microsoft's Visual C++ runtime ($($runtime -join ', ')). Was it built without the flags in .cargo\config.toml?"
        }
        # LOAD_LIBRARY_SEARCH_SYSTEM32
        if ($dlls.LoadFlags -ne 0x800) {
            throw ("$program doesn't take its DLLs only from Windows' system folder (DependentLoadFlags is 0x{0:X})." -f $dlls.LoadFlags)
        }
        $users = @(Get-UserNames $copy)
        if ($users.Count -gt 0 -and -not $Trial) {
            throw "$program names a folder under \Users\ ($($users -join ', ')): it was built on somebody's own PC. Only GitHub's builds are released. To try this script, use -Trial."
        }
    }
    $hash = Get-Sha256 (Join-Path $stage 'wintun.dll')
    if ($hash -ne $WintunSha256) { throw "wintun.dll is not the WireGuard-signed 0.14.1 build (its SHA-256 is $hash)." }
    $hash = Get-Sha256 (Join-Path $stage 'WINTUN-LICENSE.txt')
    if ($hash -ne $WintunLicenseSha256) { throw "Wintun's LICENSE.txt is not the one of 0.14.1 (its SHA-256 is $hash)." }

    New-Item -ItemType Directory -Force -Path $Out | Out-Null
    $zipPath = Join-Path (Resolve-Path -LiteralPath $Out).ProviderPath "$name.zip"
    if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    # Entry by entry: the names need "/" between folder and file, on every .NET version.
    $zip = [IO.Compression.ZipFile]::Open($zipPath, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($entry in $files.Keys) {
            [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, (Join-Path $stage $entry),
                "$name/$entry", [IO.Compression.CompressionLevel]::Optimal) | Out-Null
        }
    } finally {
        $zip.Dispose()
    }
    Write-Output $zipPath
} catch {
    Write-Output "Not packed: $($_.Exception.Message)"
    exit 1
} finally {
    if ($stage -and (Test-Path -LiteralPath $stage)) { Remove-Item -LiteralPath $stage -Recurse -Force }
}
