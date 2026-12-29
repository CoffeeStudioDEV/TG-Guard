// TG-Guard C interface for standard VeraCrypt file containers, Windows x64.
// Header layout adapted from VeraCrypt Common/Volumes.c. See vendor/License.txt.
#include "Common/Apidrvr.h"
#include "Common/Crc.h"
#include "Common/Xts.h"
#include "Common/Fat.h"
#include "Common/Format.h"
#include <bcrypt.h>
#include <strsafe.h>
#include <dbt.h>
#include <shlobj.h>
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "user32.lib")

#define API __declspec(dllexport) DWORD
#define SECTOR 512
#define MIB (1024ull * 1024)
#define VCFAIL 0x20000000u

static BOOL randomBytes(void *p, DWORD n) {
    return BCryptGenRandom(NULL, p, n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}
BOOL RandgetBytes(void *dlg, unsigned char *buf, int len, BOOL slow) {
    return randomBytes(buf, len);
}
BOOL CipherSupportsIntraDataUnitParallelization(int cipher) { return FALSE; }
void EncipherBlock(int cipher, void *data, void *ks) {
    if (cipher != AES || aes_encrypt(data, data, ks)) abort();
}
void EncipherBlocks(int cipher, void *data, void *ks, size_t n) {
    for (size_t i=0;i<n;i++) EncipherBlock(cipher, (BYTE*)data+16*i, ks);
}
typedef struct { aes_encrypt_ctx left, right; } Keys;
static BOOL keySetup(Keys *keys, BYTE *raw) {
    return !aes_encrypt_key256(raw, &keys->left) && !aes_encrypt_key256(raw+32, &keys->right);
}
static void encrypt(Keys *keys, BYTE *p, DWORD n, ULONGLONG unit) {
    UINT64_STRUCT index;
    index.Value = unit;
    EncryptBufferXTS(p, n, &index, 0, (BYTE*)&keys->left, (BYTE*)&keys->right, AES);
}

typedef struct {
    Keys keys;
    BYTE *block;
    DWORD used;
    HANDLE file;
} Writer;
int FormatWriteBufferSize = 512;
static BOOL flush(Writer *w) {
    DWORD written = 0;
    if (w->used && (!WriteFile(w->file,w->block,w->used,&written,NULL) || written != w->used)) return FALSE;
    w->used = 0;
    return TRUE;
}
BOOL WriteSector(void *dev, char *sector, char *unused, int *count, unsigned __int64 *number,
                 unsigned __int64 first, PCRYPTO_INFO crypto) {
    Writer *w = (Writer *)crypto;
    BYTE *dst = w->block+w->used;
    memcpy(dst,sector,SECTOR);
    encrypt(&w->keys,dst,SECTOR,(*number)++);
    w->used += SECTOR;
    return w->used < MIB || flush(w);
}

void DecipherBlock(int cipher, void *data, void *ks) {
    if (cipher != AES || aes_decrypt(data, data, ks)) abort();
}
void DecipherBlocks(int cipher, void *data, void *ks, size_t n) {
    for (size_t i=0;i<n;i++) DecipherBlock(cipher,(BYTE*)data+16*i,ks);
}

static BOOL passwordOf(Password *pw, const WCHAR *text) {
    int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text, -1,
        (char*)pw->Text, sizeof pw->Text, NULL, NULL);
    if (n < 2) return FALSE;
    pw->Length = n-1;
    return TRUE;
}

// Normal header, AES-256-XTS with SHA-512 and default PIM, independent salt per copy.
static BOOL header(Writer *w, BYTE *master, Password *pw, ULONGLONG size) {
    BYTE derived[64] = {0};
    Keys keys = {0};
    BCRYPT_ALG_HANDLE alg = NULL;
    BOOL ok = FALSE;
    BYTE *h = w->block;
    if (!randomBytes(h, TC_VOLUME_HEADER_GROUP_SIZE)) return FALSE;
    ZeroMemory(h + PKCS5_SALT_SIZE, HEADER_ENCRYPTED_DATA_SIZE);
    BYTE *p = h + TC_HEADER_OFFSET_MAGIC;
    mputLong(p,TC_HEADER_MAGIC_NUMBER);
    mputWord(p,VOLUME_HEADER_VERSION);
    mputWord(p,TC_VOLUME_MIN_REQUIRED_PROGRAM_VERSION);
    DWORD crc = GetCrc32(master,MASTER_KEYDATA_SIZE);
    mputLong(p,crc);
    p = h + TC_HEADER_OFFSET_VOLUME_SIZE;
    mputInt64(p,size);
    mputInt64(p,(ULONGLONG)TC_VOLUME_DATA_OFFSET);
    mputInt64(p,size);
    p = h + TC_HEADER_OFFSET_SECTOR_SIZE;
    mputLong(p,SECTOR);
    crc = GetCrc32(h + TC_HEADER_OFFSET_MAGIC, TC_HEADER_OFFSET_HEADER_CRC - TC_HEADER_OFFSET_MAGIC);
    p = h + TC_HEADER_OFFSET_HEADER_CRC;
    mputLong(p,crc);
    memcpy(h + HEADER_MASTER_KEYDATA_OFFSET,master,MASTER_KEYDATA_SIZE);
    if (!BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA512_ALGORITHM,NULL,BCRYPT_ALG_HANDLE_HMAC_FLAG)) {
        if (!BCryptDeriveKeyPBKDF2(alg,pw->Text,pw->Length,h,PKCS5_SALT_SIZE,500000,derived,sizeof derived,0)
            && keySetup(&keys,derived)) {
            encrypt(&keys,h+HEADER_ENCRYPTED_DATA_OFFSET,HEADER_ENCRYPTED_DATA_SIZE,0);
            w->used = TC_VOLUME_HEADER_GROUP_SIZE;
            ok = flush(w);
        }
        BCryptCloseAlgorithmProvider(alg,0);
    }
    SecureZeroMemory(derived,sizeof derived);
    SecureZeroMemory(&keys,sizeof keys);
    return ok;
}

#include "exfat.h"
typedef BOOL (WINAPI *CreateProgress)(DWORD mib);
API TgCreateEx(const WCHAR *path, DWORD mb, const WCHAR *password, DWORD exfat, CreateProgress progress) {
    if (mb < 16 || mb > 65536 || wcslen(path)>250 || path[1]!=L':' || path[2]!=L'\\')
        return ERROR_INVALID_PARAMETER;
    Password pw = {0};
    Writer w = {0};
    BYTE master[MASTER_KEYDATA_SIZE];
    fatparams fat = {0};
    DWORD result = ERROR_INVALID_PASSWORD;
    ULONGLONG bytes = mb*MIB - TC_TOTAL_VOLUME_HEADERS_SIZE;
    if (!passwordOf(&pw,password)) goto done;
    w.file = CreateFileW(path,GENERIC_WRITE|DELETE,0,NULL,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL);
    if (w.file == INVALID_HANDLE_VALUE) { result = GetLastError(); goto done; }
    result = ERROR_WRITE_FAULT;
    w.block = malloc(MIB);
    if (!w.block || !randomBytes(master,sizeof master) || !keySetup(&w.keys,master)
        || !header(&w,master,&pw,bytes)) goto done;

    if (exfat) {
        if (!exLayout(&w,(DWORD)(bytes/SECTOR))) goto done;
    } else {
        fat.num_sectors = (DWORD)(bytes/SECTOR);
        fat.sector_size = SECTOR;
        memcpy(fat.volume_name,"NO NAME    ",11);
        GetFatParams(&fat);
        if (FormatFat(NULL,TC_VOLUME_DATA_OFFSET/SECTOR,&fat,w.file,(PCRYPTO_INFO)&w,TRUE,FALSE)) goto done;
    }
    if (!flush(&w)) goto done;
    LARGE_INTEGER pos,zero = {0};
    if (!SetFilePointerEx(w.file,zero,&pos,FILE_CURRENT)) goto done;
    ULONGLONG end = bytes + TC_VOLUME_DATA_OFFSET;
    if ((ULONGLONG)pos.QuadPart > end) goto done;
    for (ULONGLONG left=end-pos.QuadPart; left;) {
        if (progress && !progress((DWORD)((end-left)/MIB))) { result=ERROR_CANCELLED; goto done; }
        DWORD chunk = (DWORD)min(left,MIB);
        w.used = chunk;
        if (!randomBytes(w.block,chunk) || !flush(&w)) goto done;
        left -= chunk;
    }
    if (!header(&w,master,&pw,bytes) || !FlushFileBuffers(w.file)) goto done;
    result = 0;
done:
    if (w.file && w.file!=INVALID_HANDLE_VALUE) {
        if (result) {
            FILE_DISPOSITION_INFO del = {TRUE};
            SetFileInformationByHandle(w.file,FileDispositionInfo,&del,sizeof del);
        }
        CloseHandle(w.file);
    }
    if (w.block) { SecureZeroMemory(w.block,MIB); free(w.block); }
    SecureZeroMemory(&w,sizeof w);
    SecureZeroMemory(master,sizeof master);
    SecureZeroMemory(&pw,sizeof pw);
    return result;
}

static DWORD command(DWORD ioctl,void *data,DWORD size) {
    HANDLE h = CreateFileW(L"\\\\.\\VeraCrypt",0,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,0,NULL);
    if (h==INVALID_HANDLE_VALUE) return GetLastError();
    DWORD received, status = 0;
    if (!DeviceIoControl(h,ioctl,data,size,data,size,&received,NULL)) status = GetLastError();
    else if (received != size) status = ERROR_REVISION_MISMATCH;
    CloseHandle(h);
    return status;
}
// One driver snapshot, indexed by drive letter. Do not treat a failed driver
// query or a missing DOS link as proof that a container is locked.
API TgMountedPaths(WCHAR *paths, DWORD chars) {
    if (!paths || chars != 26*TC_MAX_PATH) return ERROR_INVALID_PARAMETER;
    MOUNT_LIST_STRUCT list = {0};
    DWORD rc = command(TC_IOCTL_GET_MOUNTED_VOLUMES,&list,sizeof list);
    if (rc) return rc;
    if (list.ulMountedDrives >> 26) return ERROR_INVALID_DATA;
    ZeroMemory(paths,chars*sizeof(WCHAR));
    for (int i=0; i<26; ++i) {
        if (!(list.ulMountedDrives & (1u<<i))) continue;
        const WCHAR *name=list.wszVolume[i];
        if (!name[0] || !wmemchr(name,0,TC_MAX_PATH)) return ERROR_INVALID_DATA;
        if (!wcsncmp(name,L"\\??\\",4)) name+=4;
        if (!name[0] || FAILED(StringCchCopyW(paths+i*TC_MAX_PATH,TC_MAX_PATH,name)))
            return ERROR_INVALID_DATA;
    }
    return 0;
}

API TgCheck(const WCHAR *path,int letter) {
    MOUNT_LIST_STRUCT list = {0};
    WCHAR drive[] = L"T:", target[512], expected[] = L"\\Device\\VeraCryptVolumeT";
    if (letter<'D'||letter>'Z') return ERROR_INVALID_DRIVE;
    int index = letter-'A';
    DWORD rc = command(TC_IOCTL_GET_MOUNTED_VOLUMES,&list,sizeof list);
    if (rc) return rc;
    if (!(list.ulMountedDrives & (1u<<index))) return ERROR_NOT_FOUND;
    drive[0] = expected[_countof(expected)-2] = (WCHAR)letter;
    WCHAR *actual = list.wszVolume[index];
    if (!wcsncmp(actual,L"\\??\\",4)) actual+=4;
    if (_wcsicmp(actual,path) || !QueryDosDeviceW(drive,target,_countof(target)) ||
        _wcsicmp(target,expected)) return ERROR_WRONG_DISK;
    return 0;
}
API TgMountEx(const WCHAR *path, int letter, const WCHAR *password, BOOL readOnly) {
    MOUNT_STRUCT m = {0};
    if (letter<'D'||letter>'Z' || wcslen(path)>250 || path[1]!=L':' || path[2]!=L'\\')
        return ERROR_INVALID_PARAMETER;
    m.nDosDriveNo = letter-'A';
    if (GetLogicalDrives() & (1u<<m.nDosDriveNo)) return ERROR_ALREADY_ASSIGNED;
    StringCchCopyW(m.wszVolume,_countof(m.wszVolume),path);
    m.bExclusiveAccess = TRUE;
    m.bMountReadOnly = readOnly;
    m.bMountManager = TRUE;
    m.BytesPerSector = m.BytesPerPhysicalSector = SECTOR;
    m.pkcs5_prf = 0; // Let the official driver select the PRF for existing containers.
    DWORD rc = ERROR_INVALID_PASSWORD;
    if (passwordOf(&m.VolumePassword,password)) {
        rc = command(TC_IOCTL_MOUNT_VOLUME,&m,sizeof m);
        if (!rc && m.nReturnCode) rc = VCFAIL | m.nReturnCode;
    }
    SecureZeroMemory(&m,sizeof m);
    return rc;
}
// Match VeraCrypt's device notification sequence, including release of Explorer's
// navigation tree handles. Announce the drive again if the dismount is refused.
static void notifyDrive(int letter, WPARAM action) {
    WCHAR root[] = L"T:\\";
    root[0] = (WCHAR)letter;
    DEV_BROADCAST_VOLUME volume = {0};
    volume.dbcv_size = sizeof volume;
    volume.dbcv_devicetype = DBT_DEVTYP_VOLUME;
    volume.dbcv_unitmask = 1u << (letter-'A');
    SHChangeNotify(action==DBT_DEVICEARRIVAL ? SHCNE_DRIVEADD : SHCNE_DRIVEREMOVED,
        SHCNF_PATHW,root,NULL);
    DWORD_PTR result;
    SendMessageTimeoutW(HWND_BROADCAST,WM_DEVICECHANGE,action,(LPARAM)&volume,
        SMTO_ABORTIFHUNG,100,&result);
}

// Bind a force confirmation to this mount, even if the same file is later remounted.
API TgMountIdentity(const WCHAR *path,int letter,int *identity) {
    if (!identity) return ERROR_INVALID_PARAMETER;
    DWORD rc = TgCheck(path,letter);
    if (rc) return rc;
    VOLUME_PROPERTIES_STRUCT props = {0};
    props.driveNo = letter-'A';
    rc = command(TC_IOCTL_GET_VOLUME_PROPERTIES,&props,sizeof props);
    if (rc) return rc;
    *identity = props.uniqueId;
    return TgCheck(path,letter);
}

API TgCheckMigration(const WCHAR *path,int letter,int identity,BOOL readOnly) {
    DWORD rc=TgCheck(path,letter);
    if (rc) return rc;
    VOLUME_PROPERTIES_STRUCT props={0};
    props.driveNo=letter-'A';
    rc=command(TC_IOCTL_GET_VOLUME_PROPERTIES,&props,sizeof props);
    if (rc) return rc;
    if (props.uniqueId!=identity || props.hiddenVolume || !!props.readOnly!=!!readOnly)
        return ERROR_WRONG_DISK;
    return TgCheck(path,letter);
}

static DWORD unmountVolume(const WCHAR *path,int letter,const int *confirmed) {
    DWORD rc = TgCheck(path,letter);
    if (rc==ERROR_NOT_FOUND) return 0;
    if (rc) return rc;
    notifyDrive(letter,DBT_DEVICEREMOVEPENDING);
    for (int attempt=0; attempt<=(confirmed ? 1 : 8); ++attempt) {
        if (attempt && !confirmed) Sleep(350);
        if (confirmed) {
            int current = 0;
            rc = TgMountIdentity(path,letter,&current);
            if (!rc && current!=*confirmed) rc = ERROR_WRONG_DISK;
        } else rc = TgCheck(path,letter);
        if (rc) break;
        UNMOUNT_STRUCT u = {0};
        u.nDosDriveNo = letter-'A';
        // The first attempt is always normal. Only an open-file refusal can escalate.
        u.ignoreOpenFiles = confirmed!=NULL && attempt==1;
        rc = command(TC_IOCTL_UNMOUNT_VOLUME,&u,sizeof u);
        if (rc) break;
        if (u.nReturnCode!=ERR_FILES_OPEN && u.nReturnCode!=ERR_FILES_OPEN_LOCK) {
            rc = u.nReturnCode ? VCFAIL | u.nReturnCode : ERROR_RETRY;
            break;
        }
        rc = ERROR_BUSY;
    }
    DWORD check = TgCheck(path,letter);
    if (check == ERROR_NOT_FOUND) {
        notifyDrive(letter,DBT_DEVICEREMOVECOMPLETE);
        return 0;
    }
    if (check) return check;
    notifyDrive(letter,DBT_DEVICEARRIVAL);
    return rc;
}

API TgUnmount(const WCHAR *path,int letter) {
    return unmountVolume(path,letter,NULL);
}

API TgForceUnmount(const WCHAR *path,int letter,int identity) {
    return unmountVolume(path,letter,&identity);
}

// Restrict discovery to the selected installation and this user's standard Telegram directory.
API TgLocate(const WCHAR *exe,WCHAR *out,DWORD capacity) {
    WCHAR path[MAX_PATH], *name;
    DWORD n = GetFullPathNameW(exe,MAX_PATH,path,&name);
    if (!n || n>=MAX_PATH || !name || _wcsicmp(name,L"Telegram.exe")) return ERROR_BAD_PATHNAME;
    *name = 0;
    for (int i=0;i<2;i++) {
        if (i==1) {
            n=GetEnvironmentVariableW(L"APPDATA",path,MAX_PATH);
            if (!n || n>=MAX_PATH || FAILED(StringCchCatW(path,MAX_PATH,L"\\Telegram Desktop\\"))) continue;
        }
        if (FAILED(StringCchCatW(path,MAX_PATH,L"tdata"))) continue;
        DWORD a=GetFileAttributesW(path);
        if (a==INVALID_FILE_ATTRIBUTES || !(a&FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (a&FILE_ATTRIBUTE_REPARSE_POINT) return ERROR_ACCESS_DENIED;
        return SUCCEEDED(StringCchCopyW(out,capacity,path)) ? 0 : ERROR_INSUFFICIENT_BUFFER;
    }
    return ERROR_PATH_NOT_FOUND;
}

// Work on a single caller-selected file. No source writes, overwrites or link traversal.
typedef BOOL (CALLBACK *CopyCancelled)(void);
API TgCopyVerifiedEx(const WCHAR *from, const WCHAR *to, CopyCancelled cancelled) {
    const DWORD chunk = 128*1024;
    DWORD rc = 0, got, copied;
    BYTE *buf = NULL;
    BY_HANDLE_FILE_INFORMATION meta;
    HANDLE dst = INVALID_HANDLE_VALUE;
    HANDLE src = CreateFileW(from,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN,NULL);
    if (src==INVALID_HANDLE_VALUE) return GetLastError();
    if (!GetFileInformationByHandle(src,&meta)) { rc=GetLastError(); goto done; }
    if (meta.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY)) {
        rc=ERROR_ACCESS_DENIED; goto done;
    }
    buf = malloc(chunk*2);
    if (!buf) { rc=ERROR_OUTOFMEMORY; goto done; }
    dst = CreateFileW(to,GENERIC_READ|GENERIC_WRITE,0,NULL,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL);
    if (dst==INVALID_HANDLE_VALUE) { rc=GetLastError(); goto done; }
    for (;;) {
        if (cancelled && cancelled()) { rc=ERROR_CANCELLED; goto done; }
        if (!ReadFile(src,buf,chunk,&got,NULL)) { rc=GetLastError(); goto done; }
        if (!got) break;
        if (!WriteFile(dst,buf,got,&copied,NULL)) { rc=GetLastError(); goto done; }
        if (got!=copied) { rc=ERROR_WRITE_FAULT; goto done; }
    }
    LARGE_INTEGER zero = {0};
    if (!FlushFileBuffers(dst) || !SetFilePointerEx(src,zero,NULL,FILE_BEGIN) ||
        !SetFilePointerEx(dst,zero,NULL,FILE_BEGIN)) { rc=GetLastError(); goto done; }
    do {
        if (cancelled && cancelled()) { rc=ERROR_CANCELLED; goto done; }
        if (!ReadFile(src,buf,chunk,&got,NULL) || !ReadFile(dst,buf+chunk,chunk,&copied,NULL)) {
            rc=GetLastError(); goto done;
        }
        if (got!=copied || memcmp(buf,buf+chunk,got)) { rc=ERROR_CRC; goto done; }
    } while (got);
    SetFileTime(dst,NULL,NULL,&meta.ftLastWriteTime);
done:
    if (buf) { SecureZeroMemory(buf,chunk*2); free(buf); }
    if (dst!=INVALID_HANDLE_VALUE) CloseHandle(dst);
    CloseHandle(src);
    return rc;
}

API TgCopyVerified(const WCHAR *from, const WCHAR *to) {
    return TgCopyVerifiedEx(from,to,NULL);
}
