# Готовит выпуск Vigil в папке dist. Ничего не публикует.
param([string]$Thumbprint)
$ErrorActionPreference = "Stop"

& "$PSScriptRoot\build.ps1" --locked
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$version = [regex]::Match((Get-Content "$PSScriptRoot\Cargo.toml" -Raw), '(?m)^version = "([^"]+)"').Groups[1].Value
$dir = Join-Path $PSScriptRoot "dist\Vigil-$version"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$setup = Join-Path $dir "Vigil-Setup.exe"
Copy-Item "$PSScriptRoot\target\release\Vigil.exe" $setup -Force

if ($Thumbprint) {
    $cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My | Where-Object Thumbprint -eq $Thumbprint | Select-Object -First 1
    if (-not $cert) { throw "Сертификат $Thumbprint не найден" }
    $signed = Set-AuthenticodeSignature $setup -Certificate $cert -HashAlgorithm SHA256 -TimestampServer "http://timestamp.digicert.com"
    if ($signed.Status -ne "Valid") { throw "Не удалось подписать: $($signed.StatusMessage)" }
} else {
    Write-Host "[!] Файл не подписан: Windows будет предупреждать тех, кто его скачает" -ForegroundColor Yellow
}

$hash = (Get-FileHash $setup -Algorithm SHA256).Hash.ToLower()
[IO.File]::WriteAllText("$dir\SHA256.txt", "$hash  Vigil-Setup.exe`r`n")
Copy-Item "$PSScriptRoot\LICENSE.txt", "$PSScriptRoot\LICENSE.en.txt", "$PSScriptRoot\assets\Как проверить Vigil.txt" $dir -Force
if ([Security.Cryptography.CngKey]::Exists("Vigil updates")) {
    & "$PSScriptRoot\sign-update.ps1" -Setup $setup -Version $version -Out "$dir\update.txt"
} else {
    Write-Host "[!] Нет ключа обновлений: установленные копии эту версию не примут" -ForegroundColor Yellow
}
Write-Host "[+] Готово: $setup" -ForegroundColor Green
