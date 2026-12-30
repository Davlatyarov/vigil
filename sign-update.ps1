# Пишет подписанное описание версии, по которому Vigil узнаёт об обновлении.
param([Parameter(Mandatory)][string]$Setup, [Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][string]$Out,
    [string]$Name = "Vigil updates", [switch]$Arm64)
$ErrorActionPreference = "Stop"

$hash = (Get-FileHash $Setup -Algorithm SHA256).Hash.ToLower()
$text = "vigil-update=1`nversion=$Version`nsize=$((Get-Item $Setup).Length)`nsha256=$hash`n"
# Установщик для другого процессора программа не примет.
if ($Arm64) { $text += "arch=arm64`n" }
$ecdsa = New-Object Security.Cryptography.ECDsaCng ([Security.Cryptography.CngKey]::Open($Name))
$ecdsa.HashAlgorithm = [Security.Cryptography.CngAlgorithm]::Sha256
$signature = -join ($ecdsa.SignData([Text.Encoding]::ASCII.GetBytes($text)) | ForEach-Object { $_.ToString("x2") })
[IO.File]::WriteAllText($Out, "${text}signature=$signature`n")
