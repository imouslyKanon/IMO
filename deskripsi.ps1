
param(
    [Parameter(Mandatory=$true)][string]$Folder,
    [switch]$Recurse,
    [switch]$DeleteEncrypted
)

function Read-PasswordBytes {
    $secure = Read-Host "Masukkan password:" -AsSecureString
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try { $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
    finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    return [System.Text.Encoding]::UTF8.GetBytes($plain)
}

function Decrypt-File {
    param(
        [string]$InPath,
        [string]$OutPath,
        [byte[]]$PasswordBytes,
        [int]$Iterations = 100000
    )

    $fsIn = [System.IO.File]::OpenRead($InPath)
    try {
        $salt = New-Object byte[] 16
        $iv = New-Object byte[] 16
        $fsIn.Read($salt, 0, 16) | Out-Null
        $fsIn.Read($iv, 0, 16) | Out-Null

        $derive = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($PasswordBytes, $salt, $Iterations)
        $key = $derive.GetBytes(32)

        $aes = [System.Security.Cryptography.Aes]::Create()
        $aes.KeySize = 256
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $key
        $aes.IV = $iv

        $decryptor = $aes.CreateDecryptor()
        $cs = New-Object System.Security.Cryptography.CryptoStream($fsIn, $decryptor, [System.Security.Cryptography.CryptoStreamMode]::Read)

        $fsOut = [System.IO.File]::Open($OutPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)
        try {
            $buffer = New-Object byte[] (4kb)
            while (($read = $cs.Read($buffer, 0, $buffer.Length)) -gt 0) {
                $fsOut.Write($buffer, 0, $read)
            }
        } finally {
            $fsOut.Close()
            $cs.Close()
            $decryptor.Dispose()
            $aes.Dispose()
        }
    } finally {
        $fsIn.Close()
    }
}

if (-not (Test-Path $Folder)) { throw "Folder tidak ditemukan: $Folder" }

$pwBytes = Read-PasswordBytes

if ($Recurse) {
    $files = Get-ChildItem -Path $Folder -File -Recurse -Filter "*.svl"
} else {
    $files = Get-ChildItem -Path $Folder -File -Filter "*.svl"
}

if ($files.Count -eq 0) {
    Write-Host "Tidak ada file .svl yang ditemukan di folder tersebut."
    exit
}

foreach ($f in $files) {
    $out = [System.IO.Path]::ChangeExtension($f.FullName, $null)  # hapus .svl
    Write-Host "Decrypting: $($f.FullName) -> $out"
    try {
        Decrypt-File -InPath $f.FullName -OutPath $out -PasswordBytes $pwBytes
        if ($DeleteEncrypted) { Remove-Item $f.FullName -Force }
    } catch {
        Write-Warning "Gagal mendekripsi $($f.FullName): $_"
    }
}
