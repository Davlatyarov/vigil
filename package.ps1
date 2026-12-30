# Готовит выпуск Vigil в папке dist. Ничего не публикует. С -Mingw <папка llvm-mingw> ещё и для ARM.
param([string]$Thumbprint, [string]$Mingw)
$ErrorActionPreference = "Stop"

$kinds = @(@{ Built = "release"; Setup = "Vigil-Setup.exe"; Update = "update.txt"; Arm64 = $false })
& "$PSScriptRoot\build.ps1" --locked
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
if ($Mingw) {
    $kinds += @{ Built = "release-arm64"; Setup = "Vigil-Setup-ARM64.exe"; Update = "update-arm64.txt"; Arm64 = $true }
    & "$PSScriptRoot\build.ps1" -Mingw $Mingw --locked
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} else {
    Write-Host "[!] Без -Mingw нет версии для ARM: выпускать без неё нельзя, иначе копии на ARM не найдут обновление" -ForegroundColor Yellow
}

$version = [regex]::Match((Get-Content "$PSScriptRoot\Cargo.toml" -Raw), '(?m)^version = "([^"]+)"').Groups[1].Value
$dir = Join-Path $PSScriptRoot "dist\Vigil-$version"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Copy-Item "$PSScriptRoot\LICENSE", "$PSScriptRoot\THIRD-PARTY.txt", "$PSScriptRoot\assets\Как проверить Vigil.txt" $dir -Force
$hashes = ""
foreach ($kind in $kinds) {
    $setup = Join-Path $dir $kind.Setup
    Copy-Item "$PSScriptRoot\target\$($kind.Built)\Vigil.exe" $setup -Force

    if ($Thumbprint) {
        $cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My | Where-Object Thumbprint -eq $Thumbprint | Select-Object -First 1
        if (-not $cert) { throw "Сертификат $Thumbprint не найден" }
        $signed = Set-AuthenticodeSignature $setup -Certificate $cert -HashAlgorithm SHA256 -TimestampServer "http://timestamp.digicert.com"
        if ($signed.Status -ne "Valid") { throw "Не удалось подписать: $($signed.StatusMessage)" }
    } else {
        Write-Host "[!] Файл не подписан: Windows будет предупреждать тех, кто его скачает" -ForegroundColor Yellow
    }

    $hashes += "$((Get-FileHash $setup -Algorithm SHA256).Hash.ToLower())  $($kind.Setup)`r`n"
    if ([Security.Cryptography.CngKey]::Exists("Vigil updates")) {
        & "$PSScriptRoot\sign-update.ps1" -Setup $setup -Version $version -Out "$dir\$($kind.Update)" -Arm64:$kind.Arm64
    } else {
        Write-Host "[!] Нет ключа обновлений: установленные копии эту версию не примут" -ForegroundColor Yellow
    }
    Write-Host "[+] Готово: $setup" -ForegroundColor Green
}
[IO.File]::WriteAllText("$dir\SHA256.txt", $hashes)
