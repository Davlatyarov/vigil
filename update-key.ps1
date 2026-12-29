# Создаёт ключ, которым подписываются обновления Vigil. Закрытая половина остаётся в хранилище
# ключей Windows этого пользователя, открытая попадает в программу.
param([string]$Name = "Vigil updates", [string]$Out = "$PSScriptRoot\assets\update-key.txt")
$ErrorActionPreference = "Stop"

if (-not [Security.Cryptography.CngKey]::Exists($Name)) {
    $how = New-Object Security.Cryptography.CngKeyCreationParameters
    # Иначе не сделать запасную копию.
    $how.ExportPolicy = [Security.Cryptography.CngExportPolicies]"AllowExport, AllowPlaintextExport"
    [void][Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::ECDsaP256, $Name, $how)
    Write-Host "[+] Ключ «$Name» создан" -ForegroundColor Green
}
$key = [Security.Cryptography.CngKey]::Open($Name)
$blob = $key.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
$point = -join ($blob[8..71] | ForEach-Object { $_.ToString("x2") })
[IO.File]::WriteAllText($Out, "$point`n")
Write-Host "[+] Открытая половина: $Out"
