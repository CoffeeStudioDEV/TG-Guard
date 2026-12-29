// Short-lived, unprivileged diagnostic. Only report PIDs on the named VeraCrypt
// volume. Do not open file contents or close handles in other processes.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

typedef LONG (NTAPI *QuerySystem)(ULONG,PVOID,ULONG,PULONG);
typedef LONG (NTAPI *QueryName)(HANDLE,ULONG,PVOID,ULONG,PULONG);
typedef struct { USHORT length, capacity; PWSTR data; } ObjectName;
static QueryName queryName;
typedef struct {
    PVOID object;
    ULONG_PTR pid, value;
    ULONG access;
    USHORT trace, type;
    ULONG attributes, reserved;
} Entry;
typedef struct {
    ULONG_PTR count, reserved;
    Entry entries[1];
} Snapshot;

// Use the native x64 handle snapshot only for file handle types. Treat a
// missing interface, changed layout or restricted result as a failed scan.
static Snapshot *snapshot(void) {
    QuerySystem query = (QuerySystem)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
    if (!query) return NULL;
    for (ULONG cap=1<<20; cap<=128u<<20; cap*=2) {
        Snapshot *s = malloc(cap);
        if (!s) return NULL;
        ULONG used = 0;
        LONG rc = query(64,s,cap,&used); // SystemExtendedHandleInformation
        if (!rc && used<=cap && used>=offsetof(Snapshot,entries)
            && s->count<=(used - offsetof(Snapshot,entries))/sizeof(Entry)) return s;
        free(s);
        if ((ULONG)rc!=0xc0000004) break; // STATUS_INFO_LENGTH_MISMATCH
    }
    return NULL;
}

static int byPid(const void *a, const void *b) {
    ULONG_PTR left=((const Entry*)a)->pid, right=((const Entry*)b)->pid;
    return (left>right)-(left<right);
}

static BOOL onVolume(HANDLE process, ULONG_PTR value, const WCHAR *volume, DWORD prefix) {
    HANDLE copy;
    if (!DuplicateHandle(process,(HANDLE)value,GetCurrentProcess(),&copy,0,FALSE,0)) return FALSE;
    BOOL match=FALSE;
    if (GetFileType(copy)==FILE_TYPE_DISK) {
        WCHAR path[32768];
        DWORD len = GetFinalPathNameByHandleW(copy,path,ARRAYSIZE(path),FILE_NAME_OPENED|VOLUME_NAME_NT);
        if (len>=prefix && len<ARRAYSIZE(path) && !_wcsnicmp(volume,path,prefix)
            && (path[prefix]==0 || path[prefix]==L'\\')) match=TRUE;
        // A direct volume handle need not have a file-system path. Its NT
        // object name may be just the device, without a trailing backslash.
        if (!len && queryName) {
            ObjectName *name=(ObjectName*)path;
            ULONG used=0;
            if (queryName(copy,1,path,sizeof(path),&used)==0 && name->data) {
                DWORD chars=name->length/sizeof(WCHAR);
                match=chars>=prefix && !_wcsnicmp(volume,name->data,prefix)
                    && (chars==prefix || name->data[prefix]==L'\\');
            }
        }
    }
    CloseHandle(copy);
    return match;
}

// Some device drivers block filename queries. Bound the total wait and distribute
// short batches so one stalled handle cannot hide the rest of a large process.
static Snapshot *table;
static WCHAR target[512];
static volatile LONG cursor;
static LONG files;
static DWORD WINAPI scan(void *unused) {
    DWORD prefix=(DWORD)wcslen(target);
    DWORD session;
    if (!ProcessIdToSessionId(GetCurrentProcessId(),&session)) return 1;
    for (;;) {
        LONG first=InterlockedExchangeAdd(&cursor,32);
        if (first>=files) break;
        LONG limit=min(first+32,files);
        for (LONG i=first;i<limit;) {
            LONG next=i+1;
            DWORD pid=(DWORD)table->entries[i].pid;
            while (next<limit && table->entries[next].pid==pid) ++next;
            DWORD other;
            if (ProcessIdToSessionId(pid,&other) && other==session) {
                HANDLE process=OpenProcess(PROCESS_DUP_HANDLE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid);
                if (process) {
                    DWORD found=0;
                    for (LONG j=i;j<next;j++)
                        if (onVolume(process,table->entries[j].value,target,prefix)) ++found;
                    FILETIME creation,exitTime,kernel,user;
                    if (found && GetProcessTimes(process,&creation,&exitTime,&kernel,&user)) {
                        ULARGE_INTEGER time;
                        time.LowPart=creation.dwLowDateTime;
                        time.HighPart=creation.dwHighDateTime;
                        printf("%lu %llu %lu\n",pid,time.QuadPart,found);
                        fflush(stdout);
                    }
                    CloseHandle(process);
                }
            }
            i=next;
        }
    }
    return 0;
}

int captureEvents(void);
int wmain(int argc,WCHAR **argv) {
    if (argc==2 && !wcscmp(argv[1],L"--capture-events")) return captureEvents();
    if (argc!=2 || wcslen(argv[1])!=1 || argv[1][0]<L'D' || argv[1][0]>L'Z') return 1;
    WCHAR drive[]=L"T:", expected[]=L"\\Device\\VeraCryptVolumeT";
    drive[0]=expected[ARRAYSIZE(expected)-2]=argv[1][0];
    if (!QueryDosDeviceW(drive,target,ARRAYSIZE(target)) || _wcsicmp(target,expected)) return 2;
    HANDLE file = CreateFileW(L"NUL",0,FILE_SHARE_READ|FILE_SHARE_WRITE,NULL,OPEN_EXISTING,0,NULL);
    if (file==INVALID_HANDLE_VALUE) return 3;
    Snapshot *s=snapshot();
    USHORT type=0;
    DWORD self=GetCurrentProcessId();
    if (s) for (ULONG_PTR i=0;i<s->count;i++) {
        Entry *e=&s->entries[i];
        if (e->pid==self && e->value==(ULONG_PTR)file) { type=e->type; break; }
    }
    CloseHandle(file);
    if (!type) { free(s); return 4; }
    table=s;
    queryName=(QueryName)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtQueryObject");
    for (ULONG_PTR i=0;i<s->count;i++)
        if (s->entries[i].type==type && s->entries[i].pid!=self)
            s->entries[files++]=s->entries[i];
    qsort(s->entries,files,sizeof(Entry),byPid);
    HANDLE workers[12];
    for (int i=0;i<ARRAYSIZE(workers);i++) {
        workers[i]=CreateThread(NULL,0,scan,NULL,0,NULL);
        if (!workers[i]) ExitProcess(5);
    }
    if (WaitForMultipleObjects(ARRAYSIZE(workers),workers,TRUE,3000)!=WAIT_OBJECT_0) {
        fprintf(stderr,"Timeout after scheduling %ld of %ld file handles\n",min(cursor,files),files);
        ExitProcess(6); // Report partial results; the OS releases all diagnostic handles.
    }
    for (int i=0;i<ARRAYSIZE(workers);i++) CloseHandle(workers[i]);
    free(s);
    return 0;
}
