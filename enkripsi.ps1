param(
    [Parameter(Mandatory=$true)][string]$Folder,
    [switch]$Recurse,
    [switch]$DeleteOriginal
)

function Read-PasswordBytes {
    $secure = Read-Host "Masukkan password" -AsSecureString
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try { $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
    finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    return [System.Text.Encoding]::UTF8.GetBytes($plain)
}

function Encrypt-File {
    param(
        [string]$InPath,
        [string]$OutPath,
        [byte[]]$PasswordBytes,
        [int]$Iterations = 100000
    )

    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $salt = New-Object byte[] 16
    $rng.GetBytes($salt)

    $derive = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($PasswordBytes, $salt, $Iterations)
    $key = $derive.GetBytes(32)

    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.KeySize = 256
    $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
    $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
    $aes.Key = $key
    $iv = New-Object byte[] ($aes.BlockSize / 8)
    $rng.GetBytes($iv)
    $aes.IV = $iv

    $fsIn = [System.IO.File]::OpenRead($InPath)
    try {
        $fsOut = [System.IO.File]::Open($OutPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)
        try {
            $fsOut.Write($salt, 0, $salt.Length)
            $fsOut.Write($iv, 0, $iv.Length)

            $encryptor = $aes.CreateEncryptor()
            $cs = New-Object System.Security.Cryptography.CryptoStream($fsOut, $encryptor, [System.Security.Cryptography.CryptoStreamMode]::Write)
            try {
                $buffer = New-Object byte[] (4kb)
                while (($read = $fsIn.Read($buffer, 0, $buffer.Length)) -gt 0) {
                    $cs.Write($buffer, 0, $read)
                }
                $cs.FlushFinalBlock()
            } finally {
                $cs.Close()
                $encryptor.Dispose()
            }
        } finally {
            $fsOut.Close()
        }
    } finally {
        $fsIn.Close()
        $aes.Dispose()
        $rng.Dispose()
    }
}

if (-not (Test-Path $Folder)) { throw "Folder tidak ditemukan: $Folder" }

$pwBytes = Read-PasswordBytes

if ($Recurse) {
    $files = Get-ChildItem -Path $Folder -File -Recurse
} else {
    $files = Get-ChildItem -Path $Folder -File
}

foreach ($f in $files) {
    $out = $f.FullName + ".svl"
    Write-Host "Encrypting: $($f.FullName) -> $out"
    try {
        Encrypt-File -InPath $f.FullName -OutPath $out -PasswordBytes $pwBytes
        if ($DeleteOriginal) { Remove-Item $f.FullName -Force }
    } catch {
        Write-Warning "Gagal mengenkripsi $($f.FullName): $_"
    }
}