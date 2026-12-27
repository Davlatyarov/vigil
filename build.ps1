# Скрипт сборки FalconGuard (Neo-Pixel Edition)
$ErrorActionPreference = "Stop"

$shortHome = (cmd /c "for %I in (""$env:USERPROFILE"") do @echo %~sI").Trim()
$asciiTmp = "C:\Users\Public\falcon-tmp"
$asciiTarget = "C:\Users\Public\canary-guard-target"

New-Item -ItemType Directory -Force -Path $asciiTmp | Out-Null

$origTemp = $env:TEMP
$origTmp = $env:TMP
$env:RUSTUP_HOME = "$shortHome\.rustup"
$env:CARGO_HOME = "$shortHome\.cargo"
$env:PATH = "$shortHome\.cargo\bin;$env:PATH"
$env:TEMP = $asciiTmp
$env:TMP = $asciiTmp
$env:RUSTFLAGS = "--sysroot=$shortHome\.rustup\toolchains\stable-x86_64-pc-windows-gnu"

Push-Location $PSScriptRoot
try {
    cargo build --release --target-dir $asciiTarget @args
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $outDir = Join-Path $PSScriptRoot "target\release"
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
    $dstExe = Join-Path $outDir "FalconGuard.exe"
    $prevExe = Join-Path $outDir "FalconGuard.prev.exe"
    Remove-Item $prevExe -Force -ErrorAction SilentlyContinue
    if (Test-Path $dstExe) {
        try {
            Copy-Item "$asciiTarget\release\FalconGuard.exe" $dstExe -Force -ErrorAction Stop
        } catch {
            # Running elevated instance holds file read lock -> NTFS allows renaming an executing .exe!
            Move-Item $dstExe $prevExe -Force
            Copy-Item "$asciiTarget\release\FalconGuard.exe" $dstExe -Force
        }
    } else {
        Copy-Item "$asciiTarget\release\FalconGuard.exe" $dstExe -Force
    }
    Write-Host "[+] Готово: $dstExe" -ForegroundColor Green
} finally {
    Pop-Location
    $env:TEMP = $origTemp
    $env:TMP = $origTmp
    Remove-Item $asciiTmp -Recurse -Force -ErrorAction SilentlyContinue
}
