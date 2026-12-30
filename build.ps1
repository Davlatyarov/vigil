# Скрипт сборки Vigil. С -Mingw <папка llvm-mingw> собирает версию для ARM: target\release-arm64\Vigil.exe
[CmdletBinding(PositionalBinding = $false)]
param([string]$Mingw, [Parameter(ValueFromRemainingArguments)][string[]]$Rest)
$ErrorActionPreference = "Stop"

$shortHome = (cmd /c "for %I in (""$env:USERPROFILE"") do @echo %~sI").Trim()
$asciiTmp = "C:\Users\Public\vigil-tmp"
$asciiTarget = "C:\Users\Public\canary-guard-target"

New-Item -ItemType Directory -Force -Path $asciiTmp | Out-Null

$origTemp = $env:TEMP
$origTmp = $env:TMP
$env:RUSTUP_HOME = "$shortHome\.rustup"
$env:CARGO_HOME = "$shortHome\.cargo"
$env:PATH = "$shortHome\.cargo\bin;$env:PATH"
$env:TEMP = $asciiTmp
$env:TMP = $asciiTmp
$sysroot = "$shortHome\.rustup\toolchains\stable-x86_64-pc-windows-gnu"
$env:RUSTFLAGS = "--sysroot=$sysroot"
$built = "$asciiTarget\release"
$outName = "release"
$cargoArgs = @($Rest | Where-Object { $_ })
$armNames = "RUSTC_WRAPPER", "VIGIL_SYSROOT", "CARGO_TARGET_AARCH64_PC_WINDOWS_GNULLVM_LINKER", "CARGO_TARGET_AARCH64_PC_WINDOWS_GNULLVM_RUSTFLAGS"

if ($Mingw) {
    $target = "aarch64-pc-windows-gnullvm"
    $linker = Join-Path $Mingw "bin\aarch64-w64-mingw32-clang.exe"
    if (-not (Test-Path $linker)) { throw "Нет $linker" }
    # При сборке для другого процессора cargo не передаёт RUSTFLAGS скрипту build.rs, а без короткого
    # пути он не собирается. Поэтому путь добавляет маленькая программа, стоящая перед rustc.
    $wrapper = "$asciiTarget\rustc-short.exe"
    if (-not (Test-Path $wrapper)) {
        New-Item -ItemType Directory -Force -Path $asciiTarget | Out-Null
        [IO.File]::WriteAllText("$asciiTarget\rustc-short.rs", @'
fn main() {
    let mut args = std::env::args_os().skip(1);
    let status = std::process::Command::new(args.next().unwrap())
        .args(args)
        .arg(format!("--sysroot={}", std::env::var("VIGIL_SYSROOT").unwrap()))
        .status()
        .unwrap();
    std::process::exit(status.code().unwrap_or(1));
}
'@)
        rustc -O "--sysroot=$sysroot" "$asciiTarget\rustc-short.rs" -o $wrapper
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
    $env:RUSTFLAGS = $null
    $env:RUSTC_WRAPPER = $wrapper
    $env:VIGIL_SYSROOT = $sysroot
    $env:CARGO_TARGET_AARCH64_PC_WINDOWS_GNULLVM_LINKER = $linker
    $env:CARGO_TARGET_AARCH64_PC_WINDOWS_GNULLVM_RUSTFLAGS = "-Ctarget-feature=+crt-static"
    $built = "$asciiTarget\$target\release"
    $outName = "release-arm64"
    $cargoArgs += "--target", $target
}

Push-Location $PSScriptRoot
try {
    cargo build --release --target-dir $asciiTarget @cargoArgs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $outDir = Join-Path $PSScriptRoot "target\$outName"
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
    $dstExe = Join-Path $outDir "Vigil.exe"
    $prevExe = Join-Path $outDir "Vigil.prev.exe"
    Remove-Item $prevExe -Force -ErrorAction SilentlyContinue
    if (Test-Path $dstExe) {
        try {
            Copy-Item "$built\Vigil.exe" $dstExe -Force -ErrorAction Stop
        } catch {
            # Running elevated instance holds file read lock -> NTFS allows renaming an executing .exe!
            Move-Item $dstExe $prevExe -Force
            Copy-Item "$built\Vigil.exe" $dstExe -Force
        }
    } else {
        Copy-Item "$built\Vigil.exe" $dstExe -Force
    }
    Write-Host "[+] Готово: $dstExe" -ForegroundColor Green
} finally {
    Pop-Location
    $env:TEMP = $origTemp
    $env:TMP = $origTmp
    if ($Mingw) { $armNames | ForEach-Object { Remove-Item "Env:$_" -ErrorAction SilentlyContinue } }
    Remove-Item $asciiTmp -Recurse -Force -ErrorAction SilentlyContinue
}
