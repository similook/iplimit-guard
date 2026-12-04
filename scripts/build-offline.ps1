# Builds both static Linux binaries and self-contained Offline Bundles (with official Xray-core included)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

Write-Host "[1/4] Running Go unit tests..." -ForegroundColor Cyan
go test -v ./...

Write-Host "[2/4] Cross-compiling static Linux binaries (amd64 & arm64)..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path "dist", "dist\offline", ".tmp-xray" | Out-Null

$env:CGO_ENABLED = "0"
$env:GOOS = "linux"
$env:GOARCH = "amd64"
go build -trimpath -ldflags="-s -w" -o "dist\iplimit-guard-linux-amd64" ./cmd/iplimit-guard

$env:GOARCH = "arm64"
go build -trimpath -ldflags="-s -w" -o "dist\iplimit-guard-linux-arm64" ./cmd/iplimit-guard

$shContent = [System.IO.File]::ReadAllText("scripts\install.sh").Replace("`r`n", "`n")
[System.IO.File]::WriteAllText("scripts\install.sh", $shContent, (New-Object System.Text.UTF8Encoding $false))
[System.IO.File]::WriteAllText("dist\install.sh", $shContent, (New-Object System.Text.UTF8Encoding $false))

Write-Host "[3/4] Downloading latest official XTLS/Xray-core Linux binaries (amd64 & arm64)..." -ForegroundColor Cyan
$rel = Invoke-RestMethod -Uri "https://api.github.com/repos/XTLS/Xray-core/releases/latest"
$xver = $rel.tag_name
Write-Host "      Xray-core version: $xver"

$amdZip = ".tmp-xray\xray-amd64.zip"
$armZip = ".tmp-xray\xray-arm64.zip"
if (-not (Test-Path $amdZip)) {
    Invoke-WebRequest -Uri "https://github.com/XTLS/Xray-core/releases/download/$xver/Xray-linux-64.zip" -OutFile $amdZip -UseBasicParsing
}
if (-not (Test-Path $armZip)) {
    Invoke-WebRequest -Uri "https://github.com/XTLS/Xray-core/releases/download/$xver/Xray-linux-arm64-v8a.zip" -OutFile $armZip -UseBasicParsing
}

Write-Host "[4/4] Packaging Offline Bundles (.tar.gz)..." -ForegroundColor Cyan
foreach ($arch in @("amd64", "arm64")) {
    $pkgRoot = ".tmp-xray\pkg-$arch\iplimit-guard-offline"
    if (Test-Path ".tmp-xray\pkg-$arch") { Remove-Item -Recurse -Force ".tmp-xray\pkg-$arch" }
    New-Item -ItemType Directory -Force -Path $pkgRoot | Out-Null

    $zipPath = if ($arch -eq "amd64") { $amdZip } else { $armZip }
    $extractDir = ".tmp-xray\ext-$arch"
    if (Test-Path $extractDir) { Remove-Item -Recurse -Force $extractDir }
    Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

    Copy-Item -Force "$extractDir\xray" "$pkgRoot\iplimit-xray-linux-$arch"
    Copy-Item -Force "dist\iplimit-guard-linux-$arch" "$pkgRoot\iplimit-guard-linux-$arch"
    Copy-Item -Force "dist\install.sh" "$pkgRoot\install.sh"

    $outTar = "dist\offline\iplimit-guard-offline-$arch.tar.gz"
    tar -czf $outTar -C ".tmp-xray\pkg-$arch" iplimit-guard-offline
}

Remove-Item -Recurse -Force ".tmp-xray"
Write-Host "[OK] Offline bundles ready in dist\offline\:" -ForegroundColor Green
Get-ChildItem "dist\offline" | Select-Object Name, @{N="SizeMB";E={[Math]::Round($_.Length/1MB, 2)}}
