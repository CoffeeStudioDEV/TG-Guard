param([Parameter(Mandatory)][string]$Image, [Parameter(Mandatory)][string]$Destination)
$ErrorActionPreference='Stop'
# Both loaders expect exactly 64 ASCII characters, without BOM or trailing newline.
$sha=[Security.Cryptography.SHA256]::Create()
$stream=[IO.File]::OpenRead($Image)
try {
    $hash=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','')
} finally {
    $stream.Dispose()
    $sha.Dispose()
}
if (![IO.File]::Exists($Destination) -or [IO.File]::ReadAllText($Destination) -cne $hash) {
    [IO.File]::WriteAllText($Destination,$hash,[Text.Encoding]::ASCII)
}
