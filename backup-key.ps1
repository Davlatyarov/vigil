# Сохраняет ключ обновлений Vigil в файл под паролем или возвращает его из файла (-Restore).
# Пароль нигде не записывается: без него файл бесполезен.
param([switch]$Restore, [string]$File = "$([Environment]::GetFolderPath('Desktop'))\Vigil-update.vigilkey",
    [string]$Name = "Vigil updates", [string]$PublicKey = "$PSScriptRoot\assets\update-key.txt", [Security.SecureString]$Password)
$ErrorActionPreference = "Stop"
$mark = "vigil-key-backup=1"
$rounds = 600000
$format = [Security.Cryptography.CngKeyBlobFormat]::EccPrivateBlob

function Get-Text([Security.SecureString]$secret) { (New-Object Net.NetworkCredential("", $secret)).Password }

# 32 байта для шифрования и 32 для проверки целостности.
function Get-Keys([string]$text, [byte[]]$salt) {
    $kdf = New-Object Security.Cryptography.Rfc2898DeriveBytes($text, $salt, $rounds, [Security.Cryptography.HashAlgorithmName]::SHA256)
    $all = $kdf.GetBytes(64)
    @{ Aes = [byte[]]$all[0..31]; Mac = [byte[]]$all[32..63] }
}

function Get-Point($key) {
    $blob = $key.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
    -join ($blob[8..71] | ForEach-Object { $_.ToString("x2") })
}

function Unprotect-Key([string]$path, [string]$text) {
    $lines = [IO.File]::ReadAllLines($path)
    if ($lines.Count -lt 5 -or $lines[0] -ne $mark) { throw "Это не копия ключа Vigil: $path" }
    $salt, $iv, $data, $mac = $lines[1..4] | ForEach-Object { , [Convert]::FromBase64String($_) }
    $keys = Get-Keys $text $salt
    $hmac = New-Object Security.Cryptography.HMACSHA256(, $keys.Mac)
    if ([Convert]::ToBase64String($hmac.ComputeHash([byte[]]($salt + $iv + $data))) -ne [Convert]::ToBase64String($mac)) {
        throw "Пароль неверный, или файл повреждён"
    }
    $aes = [Security.Cryptography.Aes]::Create(); $aes.Key = $keys.Aes; $aes.IV = $iv
    , $aes.CreateDecryptor().TransformFinalBlock($data, 0, $data.Length)
}

function Open-Blob([byte[]]$blob) {
    [Security.Cryptography.CngKey]::Import($blob, $format)
}

$expected = [IO.File]::ReadAllText($PublicKey).Trim()

if ($Restore) {
    if ([Security.Cryptography.CngKey]::Exists($Name)) { throw "Ключ «$Name» уже есть на этом компьютере, заменять его не буду" }
    if (-not $Password) { $Password = Read-Host "Пароль от копии" -AsSecureString }
    $blob = Unprotect-Key $File (Get-Text $Password)
    if ((Get-Point (Open-Blob $blob)) -ne $expected) { throw "В файле другой ключ, не тот, который знает Vigil" }
    $how = New-Object Security.Cryptography.CngKeyCreationParameters
    $how.ExportPolicy = [Security.Cryptography.CngExportPolicies]"AllowExport, AllowPlaintextExport"
    $how.Parameters.Add((New-Object Security.Cryptography.CngProperty($format.Format, $blob, "None")))
    [void][Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::ECDsaP256, $Name, $how)
    Write-Host "[+] Ключ «$Name» восстановлен" -ForegroundColor Green
    return
}

if (Test-Path $File) { throw "Файл уже есть, заменять его не буду: $File" }
$key = [Security.Cryptography.CngKey]::Open($Name)
if ((Get-Point $key) -ne $expected) { throw "Ключ «$Name» не подходит к $PublicKey" }
if (-not $Password) {
    Write-Host "Придумайте пароль не короче 12 знаков и сохраните его отдельно от файла. Восстановить его нельзя."
    $Password = Read-Host "Пароль" -AsSecureString
    if ((Get-Text $Password) -cne (Get-Text (Read-Host "Ещё раз" -AsSecureString))) { throw "Пароли не совпали, запустите ещё раз" }
}
$text = Get-Text $Password
if ($text.Length -lt 12) { throw "Пароль короче 12 знаков, запустите ещё раз" }

Write-Host "Шифрую и проверяю, это займёт около 20 секунд"
$salt = New-Object byte[] 16
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($salt)
$keys = Get-Keys $text $salt
$aes = [Security.Cryptography.Aes]::Create(); $aes.Key = $keys.Aes
$blob = $key.Export($format)
$data = $aes.CreateEncryptor().TransformFinalBlock($blob, 0, $blob.Length)
$hmac = New-Object Security.Cryptography.HMACSHA256(, $keys.Mac)
$mac = $hmac.ComputeHash([byte[]]($salt + $aes.IV + $data))
[IO.File]::WriteAllLines($File, [string[]](@($mark) + ($salt, $aes.IV, $data, $mac | ForEach-Object { [Convert]::ToBase64String($_) })))

# Копия, которую не прочитать, хуже, чем никакой.
if ((Get-Point (Open-Blob (Unprotect-Key $File $text))) -ne $expected) { throw "Копия не читается: $File" }
Write-Host "[+] Копия готова и проверена: $File" -ForegroundColor Green
Write-Host "Перенесите файл на флешку или в другое надёжное место вне этого компьютера."
