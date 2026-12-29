param([Parameter(Mandatory)][string]$Directory)
$ErrorActionPreference='Stop'
Import-Module "$PSHOME\Modules\Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1"
Import-Module "$PSHOME\Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1"
$cache=[IO.Directory]::CreateDirectory($Directory).FullName
$driver=Join-Path $cache 'veracrypt.sys'
if (![IO.File]::Exists($driver)) {
    & "$PSScriptRoot\extract-driver.ps1" -Directory $cache
}
$digest='7745B5194E5B4659CF3F8DD57096A18EE4C810899DAD69081168D43E3683501E'
if ((Get-FileHash -LiteralPath $driver -Algorithm SHA256).Hash -ne $digest) {
    throw 'VeraCrypt x64 driver SHA-256 mismatch'
}
$signature=Get-AuthenticodeSignature -LiteralPath $driver
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne '6022340C9F4CB00307DF8DB036D392ADAC766212') {
    throw 'VeraCrypt driver Microsoft signature verification failed'
}
