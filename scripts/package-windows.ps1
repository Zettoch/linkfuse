<#
.SYNOPSIS
    Packs the built Windows programs into the zip that people download.

.DESCRIPTION
    Builds nothing. Takes linkfuse-gui.exe and linkfuse.exe, Wintun's DLL and licence, and the
    licence texts of the crates (see about.toml), adds the install and uninstall scripts, and
    writes linkfuse-<version>-windows-x64.zip with one folder of that name inside. Its path is
    the last line of the output.

    It refuses programs of another version than Cargo.toml, a wintun.dll or licence that isn't
    the official 0.14.1 one, and programs that hold a folder of a Windows user. A program built
    on somebody's own PC holds that PC's user name several hundred times, so only builds from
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
