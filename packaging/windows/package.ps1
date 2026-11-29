# Builds the Windows setup: dist/installer/Bifrost-<version>-setup.exe.
# Build only: never installs Bifrost and never starts the setup.
#
# Needs NSIS 3 (makensis). CI uses the pinned portable NSIS 3.13 from
# fetch-nsis.ps1; locally any NSIS 3 works, including Homebrew's on macOS
# (`brew install makensis`) for cross-building.
#
#   pwsh packaging/windows/package.ps1 [-Version 1.2.3] [-BinDir <folder>]
#        [-MakeNsis <makensis>] [-NoWebView2Bootstrapper] [-OutDir <folder>]
#        [-BinariesOnly]
#
# -BinDir holds bifrost-client.exe, bifrost-server.exe and bifrost-quick.exe
# (windows/amd64). Without it the script builds them: both web dashboards, the
# two CLIs with `go build`, and the desktop app with `wails3 build`, into
# <OutDir>/bin. -BinariesOnly stops after that, so CI can sign the programs
# before packaging them with a second run that passes -BinDir.
[CmdletBinding()]
param(
    [string]$Version,
    [string]$BinDir,
    [string]$MakeNsis = $env:BIFROST_MAKENSIS,
    [switch]$NoWebView2Bootstrapper,
    [string]$OutDir,
    [switch]$BinariesOnly
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$here = $PSScriptRoot
$root = (Resolve-Path (Join-Path $here '../..')).Path
if (!$OutDir) { $OutDir = Join-Path $root 'dist/installer' }

# Official Microsoft Edge WebView2 evergreen bootstrapper.
$webView2Url = 'https://go.microsoft.com/fwlink/p/?LinkId=2124703'
$programs = @{ core = @('bifrost-client.exe', 'bifrost-server.exe'); gui = @('bifrost-quick.exe') }

# --- Version ---------------------------------------------------------------
if (!$Version) {
    $described = (& git -C $root describe --tags --always 2>$null)
    $Version = if ($LASTEXITCODE -eq 0 -and $described) { "$described".Trim() } else { '0.0.0-dev' }
}
$Version = $Version.TrimStart('v')
if ($Version -match '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)') {
    $numeric = "$($Matches[1]).$($Matches[2]).$($Matches[3]).0"
} else {
    # An untagged commit (git describe printed a hash): mark it as a dev build.
    $Version = "0.0.0-dev+$Version"
    $numeric = '0.0.0.0'
}
Write-Host "Bifrost $Version ($numeric)"

# --- makensis --------------------------------------------------------------
if (!$MakeNsis -and !$BinariesOnly) {
    $found = Get-Command makensis -ErrorAction SilentlyContinue
    if ($found) { $MakeNsis = $found.Source }
}
if (!$BinariesOnly -and (!$MakeNsis -or !(Test-Path -LiteralPath $MakeNsis -PathType Leaf))) {
    throw "NSIS 3 compiler not found ('$MakeNsis'). Pass -MakeNsis, set BIFROST_MAKENSIS, or put makensis on PATH."
}

function Invoke-Checked([string]$File, [string[]]$Arguments, [string]$WorkingDirectory = $root, [hashtable]$Environment = @{}) {
    Write-Host "> $File $($Arguments -join ' ')"
    $saved = @{}
    foreach ($key in $Environment.Keys) {
        $saved[$key] = [Environment]::GetEnvironmentVariable($key)
        [Environment]::SetEnvironmentVariable($key, $Environment[$key])
    }
    Push-Location $WorkingDirectory
    try {
        & $File @Arguments
        if ($LASTEXITCODE) { throw "$File failed ($LASTEXITCODE)" }
    } finally {
        Pop-Location
        foreach ($key in $saved.Keys) { [Environment]::SetEnvironmentVariable($key, $saved[$key]) }
    }
}

# --- Binaries --------------------------------------------------------------
if (!$BinDir) {
    $BinDir = Join-Path $OutDir 'bin'
    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
    $npm = (Get-Command npm -ErrorAction Stop).Source
    foreach ($ui in 'web/server', 'web/client') {
        Invoke-Checked $npm @('ci', '--no-fund', '--no-audit') (Join-Path $root $ui)
        Invoke-Checked $npm @('run', 'build') (Join-Path $root $ui)
    }
    $commit = (& git -C $root rev-parse --short HEAD).Trim()
    $buildTime = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $pkg = 'github.com/rennerdo30/bifrost-proxy/internal/version'
    $ldflags = "-s -w -X $pkg.Version=$Version -X $pkg.GitCommit=$commit -X $pkg.BuildTime=$buildTime"
    $go = (Get-Command go -ErrorAction Stop).Source
    $winEnv = @{ GOOS = 'windows'; GOARCH = 'amd64'; CGO_ENABLED = '0' }
    Invoke-Checked $go @('build', '-trimpath', '-ldflags', $ldflags, '-o', (Join-Path $BinDir 'bifrost-client.exe'), './cmd/client') $root $winEnv
    Invoke-Checked $go @('build', '-trimpath', '-ldflags', $ldflags, '-o', (Join-Path $BinDir 'bifrost-server.exe'), './cmd/server') $root $winEnv
    $wails = (Get-Command wails3 -ErrorAction Stop).Source
    Invoke-Checked $wails @('build', 'GOOS=windows', 'ARCH=amd64') (Join-Path $root 'desktop')
    Copy-Item -LiteralPath (Join-Path $root 'desktop/bin/bifrost-quick.exe') -Destination $BinDir -Force
}
foreach ($program in $programs.core + $programs.gui) {
    if (!(Test-Path -LiteralPath (Join-Path $BinDir $program) -PathType Leaf)) { throw "Missing $program in $BinDir" }
}
if ($BinariesOnly) {
    Write-Host "Binaries in $BinDir"
    return
}

# --- Stage -----------------------------------------------------------------
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$stageRoot = Join-Path $OutDir 'stage'
if (Test-Path -LiteralPath $stageRoot) { Remove-Item -LiteralPath $stageRoot -Recurse -Force }
$stage = Join-Path $stageRoot 'publish'
$core = Join-Path $stage 'core'
$gui = Join-Path $stage 'gui'
New-Item -ItemType Directory -Path $core, $gui | Out-Null
foreach ($program in $programs.core) { Copy-Item -LiteralPath (Join-Path $BinDir $program) -Destination $core }
foreach ($program in $programs.gui) { Copy-Item -LiteralPath (Join-Path $BinDir $program) -Destination $gui }
Copy-Item -LiteralPath (Join-Path $root 'desktop/build/windows/icon.ico') -Destination (Join-Path $core 'bifrost.ico')
# CRLF: the setup's license page shows LF-only text as one long line.
(Get-Content -LiteralPath (Join-Path $root 'LICENSE')) -join "`r`n" | Set-Content -LiteralPath (Join-Path $core 'LICENSE.txt') -Encoding utf8 -NoNewline

# --- Generated NSIS includes -----------------------------------------------
function Quote-Nsis([string]$Value) { $Value.Replace('$', '$$').Replace('"', '$\"') }

# Exact payload list for uninstall (paths relative to the install folder) and
# a lock check for every file setup replaces. The payload is flat.
$manifest = [Collections.Generic.List[string]]::new()
$preflight = [Collections.Generic.List[string]]::new()
foreach ($file in @(Get-ChildItem -LiteralPath $core -File) + @(Get-ChildItem -LiteralPath $gui -File)) {
    $name = Quote-Nsis $file.Name
    $manifest.Add('FileWrite $8 "F|' + $name + '$\r$\n"')
    $preflight.Add('${If} ${FileExists} "$INSTDIR\' + $name + '"')
    $preflight.Add('ClearErrors')
    $preflight.Add('FileOpen $7 "$INSTDIR\' + $name + '" a')
    $preflight.Add('IfErrors locked')
    $preflight.Add('FileClose $7')
    $preflight.Add('${EndIf}')
}
$manifest | Set-Content -LiteralPath (Join-Path $stageRoot 'install-manifest.nsh') -Encoding utf8
$preflight | Set-Content -LiteralPath (Join-Path $stageRoot 'preflight-files.nsh') -Encoding utf8

# Default configs as FileWrite lines; placeholders become installer variables.
function Convert-Template([string]$Template, [string]$Target) {
    $lines = foreach ($line in Get-Content -LiteralPath $Template) {
        $quoted = (Quote-Nsis $line).Replace('@LOG_DIR@', '$LogDir').Replace('@SERVER_ADDRESS@', '$Upstream').Replace('@API_TOKEN@', '$ApiToken')
        'FileWrite $8 "' + $quoted + '$\r$\n"'
    }
    $lines | Set-Content -LiteralPath $Target -Encoding utf8
}
Convert-Template (Join-Path $here 'config/client.yaml') (Join-Path $stageRoot 'client-config.nsh')
Convert-Template (Join-Path $here 'config/server.yaml') (Join-Path $stageRoot 'server-config.nsh')

# --- WebView2 bootstrapper -------------------------------------------------
$nsisArgs = [Collections.Generic.List[string]]::new()
if ($NoWebView2Bootstrapper) {
    $nsisArgs.Add('-DNO_WEBVIEW2_BOOTSTRAPPER')
} else {
    $bootstrapper = Join-Path $stageRoot 'MicrosoftEdgeWebview2Setup.exe'
    Invoke-WebRequest -Uri $webView2Url -OutFile $bootstrapper -MaximumRetryCount 4 -RetryIntervalSec 5
    if ($IsWindows) {
        $signature = Get-AuthenticodeSignature -LiteralPath $bootstrapper
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
            throw "WebView2 bootstrapper signature check failed: $($signature.Status) $($signature.SignerCertificate.Subject)"
        }
    }
}

# --- Compile ---------------------------------------------------------------
$setup = Join-Path $OutDir "Bifrost-$Version-setup.exe"
# The script and the generated includes are UTF-8 (German text); makensis on
# Windows would otherwise read BOM-less files in the ANSI code page.
$nsisArgs.AddRange([string[]]@('-INPUTCHARSET', 'UTF8', '-V3', '-WX', "-DVERSION=$Version", "-DVI_VERSION=$numeric", "-DSRC=$stage", "-DOUTFILE=$setup", (Join-Path $here 'bifrost.nsi')))
Invoke-Checked $MakeNsis $nsisArgs.ToArray() $here

$artifact = Get-Item -LiteralPath $setup
$hash = (Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash.ToLowerInvariant()
"$hash  $($artifact.Name)" | Set-Content -LiteralPath "$setup.sha256" -Encoding ascii
Write-Host ('{0:N0} bytes  {1}' -f $artifact.Length, $artifact.FullName)
Write-Host "SHA-256 $hash"
