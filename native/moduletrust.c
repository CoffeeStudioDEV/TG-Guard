// Offline checks for DLLs already mapped by TG-Guard or its managed client.
#include <windows.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <bcrypt.h>
#pragma comment(lib, "wintrust.lib")

// A catalog match or an inconclusive lookup leaves classification to Sysmon.
static BOOL noCatalog(HANDLE file, LPCWSTR algorithm)
{
    HCATADMIN admin = NULL;
    if (!CryptCATAdminAcquireContext2(&admin, NULL, algorithm, NULL, 0)) return FALSE;
    BYTE hash[64];
    DWORD size = sizeof hash;
    LARGE_INTEGER start = {0};
    BOOL absent = FALSE;
    if (SetFilePointerEx(file, start, NULL, FILE_BEGIN) &&
        CryptCATAdminCalcHashFromFileHandle2(admin, file, &size, hash, 0)) {
        SetLastError(ERROR_SUCCESS);
        HCATINFO catalog = CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, NULL);
        if (catalog) CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
        else {
            DWORD error = GetLastError();
            absent = error == ERROR_NOT_FOUND || error == (DWORD)CRYPT_E_NOT_FOUND || error == ERROR_SUCCESS;
        }
    }
    CryptCATAdminReleaseContext(admin, 0);
    return absent;
}

// 1 = no embedded signature or registered catalog, 2 = invalid, 0 = no action.
__declspec(dllexport) DWORD TgModuleRisk(LPCWSTR path)
{
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) return 0;
    BY_HANDLE_FILE_INFORMATION info;
    DWORD result = 0;
    if (GetFileInformationByHandle(file, &info) &&
        !(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
        WINTRUST_FILE_INFO image = {sizeof image};
        image.pcwszFilePath = path;
        image.hFile = file;
        WINTRUST_DATA trust = {sizeof trust};
        trust.dwUIChoice = WTD_UI_NONE;
        trust.fdwRevocationChecks = WTD_REVOKE_NONE;
        trust.dwUnionChoice = WTD_CHOICE_FILE;
        trust.pFile = &image;
        trust.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
        trust.dwStateAction = WTD_STATEACTION_VERIFY;
        GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        LONG status = WinVerifyTrust(INVALID_HANDLE_VALUE, &action, &trust);
        trust.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(INVALID_HANDLE_VALUE, &action, &trust);
        if (status == TRUST_E_NOSIGNATURE && noCatalog(file, BCRYPT_SHA256_ALGORITHM) &&
            noCatalog(file, BCRYPT_SHA1_ALGORITHM)) result = 1;
        else if (status == TRUST_E_BAD_DIGEST || status == CERT_E_REVOKED) result = 2;
    }
    CloseHandle(file);
    return result;
}
