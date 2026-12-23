$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

try {
    $pkg = Get-Content (Join-Path $RepoRoot 'package.json') -Raw | ConvertFrom-Json
    $version = [string]$pkg.version
    if (-not $version) { throw 'Could not read version from package.json' }

    Write-Host "Building HoneyShield VPN v$version Personal Installer..."

    # Ensure frontend bundle is built before building honeyshield-ui (custom-protocol embeds dist/)
    npm run build
    if ($LASTEXITCODE -ne 0) { throw 'Frontend build failed' }

    $targetDirArg = @()
    $binDir = Join-Path $RepoRoot 'target\release'
    $svcRunning = Get-Process -Name 'honeyshield-service' -ErrorAction SilentlyContinue
    if ($svcRunning -and (Test-Path (Join-Path $binDir 'honeyshield-service.exe'))) {
        $pkgTarget = Join-Path $RepoRoot 'target\pkg_target'
        Write-Host "Note: Active honeyshield-service process detected; building installer binaries cleanly in $pkgTarget"
        $targetDirArg = @('--target-dir', $pkgTarget)
        $binDir = Join-Path $pkgTarget 'release'
    }

    cargo build -p honeyshield-service --release @targetDirArg
    if ($LASTEXITCODE -ne 0) { throw 'Service release build failed' }

    cargo build -p honeyshield-ui --release --features custom-protocol @targetDirArg
    if ($LASTEXITCODE -ne 0) { throw 'UI release build failed' }

    $makensis = $null
    $candidates = @(
        (Get-Command makensis.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue),
        'C:\Program Files (x86)\NSIS\makensis.exe',
        'C:\Program Files\NSIS\makensis.exe',
        (Join-Path $env:LOCALAPPDATA 'tauri\NSIS\makensis.exe')
    )
    foreach ($cand in $candidates) {
        if ($cand -and (Test-Path $cand)) {
            $makensis = $cand
            break
        }
    }
    if (-not $makensis) {
        throw 'NSIS (makensis.exe) not found in PATH, Program Files, or %LOCALAPPDATA%\tauri\NSIS.'
    }

    $outDir = Join-Path $RepoRoot 'target\installer'
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null

    $nsiPath = Join-Path $RepoRoot 'installer\honeyshield.nsi'
    & $makensis /V3 /WX "/DPRODUCT_VERSION=$version" "/DBIN_DIR=$binDir" $nsiPath
    if ($LASTEXITCODE -ne 0) { throw "makensis.exe failed with exit code $LASTEXITCODE" }

    $installerExe = Join-Path $outDir "HoneyShieldVPN-$version-x64-Setup.exe"
    if (-not (Test-Path $installerExe)) {
        throw "Expected installer was not produced at $installerExe"
    }

    $hash = (Get-FileHash $installerExe -Algorithm SHA256).Hash
    $sizeBytes = (Get-Item $installerExe).Length
    Write-Host "INSTALLER_BUILT: $installerExe ($sizeBytes bytes, SHA256=$hash)"
}
finally {
    Pop-Location
}
