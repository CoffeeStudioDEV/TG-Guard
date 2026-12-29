param([Parameter(Mandatory)][string]$Directory)
$ErrorActionPreference='Stop'
$name='VeraCrypt_Setup_x64_1.26.31.msi'
$msi=Join-Path $Directory $name
if (!(Test-Path -LiteralPath $msi)) {
    Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/veracrypt/VeraCrypt/releases/download/VeraCrypt_1.26.31/$name" -OutFile $msi
}
if ((Get-FileHash -LiteralPath $msi).Hash -ne '6B0DBCC1D6910EC9F045689DD29172B4AE825B5FDCDAE1A2D5F1E5B692782265') {throw 'VeraCrypt MSI hash mismatch'}
$signature=Get-AuthenticodeSignature -LiteralPath $msi
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne '86E1D426731E79117452F090188A828426B29B5F') {throw 'Invalid VeraCrypt MSI signature'}
# Open the MSI database read-only. No install actions are executed.
if (!('GuardCab' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
public static class GuardCab {
    [DllImport("msi.dll", CharSet=CharSet.Unicode)] static extern uint MsiOpenDatabaseW(string path,IntPtr mode,out uint db);
    [DllImport("msi.dll", CharSet=CharSet.Unicode)] static extern uint MsiDatabaseOpenViewW(uint db,string sql,out uint view);
    [DllImport("msi.dll")] static extern uint MsiViewExecute(uint view,uint record);
    [DllImport("msi.dll")] static extern uint MsiViewFetch(uint view,out uint record);
    [DllImport("msi.dll")] static extern uint MsiRecordReadStream(uint record,uint field,[Out] byte[] data,ref uint count);
    [DllImport("msi.dll")] static extern uint MsiCloseHandle(uint handle);
    static void Check(uint rc) { if(rc!=0) throw new IOException("MSI read error "+rc); }
    public static void Extract(string path,string cab) {
        uint db=0,view=0,record=0;
        try {
            Check(MsiOpenDatabaseW(path,IntPtr.Zero,out db));
            Check(MsiDatabaseOpenViewW(db,"SELECT `Data` FROM `_Streams` WHERE `Name`='VeraCrypt.cab'",out view));
            Check(MsiViewExecute(view,0));
            Check(MsiViewFetch(view,out record));
            byte[] data=new byte[65536];
            using (var output=File.Create(cab)) {
                while (true) {
                    uint count=(uint)data.Length;
                    Check(MsiRecordReadStream(record,1,data,ref count));
                    if (count==0) break;
                    output.Write(data,0,(int)count);
                }
            }
        } finally {
            if(record!=0) MsiCloseHandle(record);
            if(view!=0) MsiCloseHandle(view);
            if(db!=0) MsiCloseHandle(db);
        }
    }
}
'@
}
$cab=Join-Path $Directory 'veracrypt-1.26.31.cab'
[GuardCab]::Extract($msi,$cab)
& "$env:WINDIR\System32\expand.exe" $cab '-F:veracrypt.sys' $Directory
if ($LASTEXITCODE) {throw 'Driver extraction failed'}
