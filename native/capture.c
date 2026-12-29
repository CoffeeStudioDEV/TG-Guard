#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <stdio.h>
#pragma comment(lib,"advapi32.lib")

// Manifest Microsoft-Windows-Graphics-Capture-Server v0. The event header
// belongs to the broker, the UInt32 payload identifies the capture client.
static const GUID provider={0x7d0cbd25,0x390e,0x524d,{0x8c,0x1e,0x2a,0x8e,0x84,0x60,0x55,0xc0}};
static const GUID win32k={0x8c416c79,0xd49b,0x4f01,{0xa4,0x67,0xe5,0x6d,0x3a,0xa8,0x23,0x4c}};
static const GUID dxg={0x802ec45a,0x1e99,0x4b83,{0x99,0x20,0x87,0xc9,0x82,0x77,0xba,0x9d}};
static TRACEHANDLE reader;
static DWORD localSession;

// Win32k does not identify the source pixels. On some Windows builds,
// a desktop read creates a process-owned bitmap and a shared palette, then
// destroys that exact pair, in order, on one thread. This is a hint only.
// Keep a bounded number of partial sequences. Never export handles or pixels.
typedef struct {
    DWORD pid,tid;
    ULONGLONG bitmap,palette;
    LONGLONG began;
    int stage;
} GdiSequence;
static GdiSequence pending[512];

static BOOL gdiReadHint(PEVENT_RECORD e) {
    EVENT_HEADER *h=&e->EventHeader;
    USHORT id=h->EventDescriptor.Id;
    if ((id!=455 && id!=456) || (e->UserDataLength!=20 && e->UserDataLength!=16)) return FALSE;
    DWORD fields[3]; // type, session, owner
    ULONGLONG handle=0;
    size_t width=e->UserDataLength-sizeof fields;
    memcpy(&handle,e->UserData,width);
    memcpy(fields,(BYTE*)e->UserData+width,sizeof fields);
    if (fields[1]!=localSession || !handle) return FALSE;
    DWORD pid=h->ProcessId,tid=h->ThreadId;
    GdiSequence *s=&pending[((tid>>2)^(pid*31u))%ARRAYSIZE(pending)];
    LONGLONG t=h->TimeStamp.QuadPart;
    if (id==455 && fields[0]==5 && fields[2]==pid) {
        s->pid=pid; s->tid=tid; s->began=t; s->bitmap=handle; s->stage=1;
        return FALSE;
    }
    if (!s->stage || s->tid!=tid || s->pid!=pid) return FALSE;
    if (t<s->began || t-s->began>1000000) { s->stage=0; return FALSE; }
    if (s->stage==1 && id==455 && fields[0]==8 && !fields[2]) {
        s->palette=handle; s->stage=2;
    } else if (s->stage==2 && id==456 && fields[0]==5 && fields[2]==pid && handle==s->bitmap) {
        s->stage=3;
    } else {
        BOOL match=s->stage==3 && id==456 && fields[0]==8 && !fields[2] && handle==s->palette;
        s->stage=0;
        return match;
    }
    return FALSE;
}

static void WINAPI captureRecord(PEVENT_RECORD e) {
    const EVENT_DESCRIPTOR *d=&e->EventHeader.EventDescriptor;
    if (d->Version!=0) return;
    DWORD pid=e->EventHeader.ProcessId,session;
    const GUID *source=&e->EventHeader.ProviderId;
    const char *kind=NULL;
    if (!memcmp(source,&win32k,sizeof win32k)) {
        if (!pid || !gdiReadHint(e)) return;
        kind="GDI";
    } else {
        if (!memcmp(source,&provider,sizeof provider)) {
            if ((d->Id!=1 && d->Id!=2) || e->UserDataLength!=sizeof(DWORD)) return;
            memcpy(&pid,e->UserData,sizeof pid);
            kind=d->Id==1 ? "WGC" : "WGC_END";
        } else if (!memcmp(source,&dxg,sizeof dxg)) {
            if (d->Id==1073) kind="DXGI";
            else if (d->Id==1078) kind="DXGI_END";
            else return;
        } else return;
        if (!pid || !ProcessIdToSessionId(pid,&session) || session!=localSession) return;
    }
    printf("%s %lu %lld\n",kind,pid,e->EventHeader.TimeStamp.QuadPart);
    fflush(stdout);
}

// Filter at the source so no unrelated high-volume rendering events are requested.
static DWORD enablePair(TRACEHANDLE session,const GUID *source,ULONGLONG keyword,USHORT a,USHORT b) {
    struct { BOOLEAN include; UCHAR pad; USHORT count; USHORT ids[2]; } pair={TRUE,0,2,{a,b}};
    EVENT_FILTER_DESCRIPTOR filter={(ULONGLONG)&pair,sizeof pair,EVENT_FILTER_TYPE_EVENT_ID};
    ENABLE_TRACE_PARAMETERS params={0};
    params.Version=ENABLE_TRACE_PARAMETERS_VERSION_2;
    params.EnableFilterDesc=&filter;
    params.FilterDescCount=1;
    return EnableTraceEx2(session,source,EVENT_CONTROL_CODE_ENABLE_PROVIDER,TRACE_LEVEL_INFORMATION,
        keyword,0,2000,&params);
}

static DWORD WINAPI consumeCapture(void *unused) {
    return ProcessTrace(&reader,1,NULL,NULL);
}

int captureEvents(void) {
    if (!ProcessIdToSessionId(GetCurrentProcessId(),&localSession)) return ERROR_INVALID_DATA;
    WCHAR name[80];
    swprintf_s(name,ARRAYSIZE(name),L"TG-Guard.GraphicsCapture.%lu",GetCurrentProcessId());
    struct { EVENT_TRACE_PROPERTIES p; WCHAR room[1024]; } storage={0};
    EVENT_TRACE_PROPERTIES *p=&storage.p;
    p->Wnode.BufferSize=sizeof storage;
    p->Wnode.Flags=WNODE_FLAG_TRACED_GUID;
    p->Wnode.ClientContext=1;
    p->BufferSize=64;
    p->FlushTimer=1;
    p->LogFileMode=EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING;
    p->LoggerNameOffset=sizeof *p;
    TRACEHANDLE session;
    DWORD rc=StartTraceW(&session,name,p);
    if (rc) return rc;
    EVENT_TRACE_LOGFILEW log={0};
    log.LoggerName=name;
    log.ProcessTraceMode=PROCESS_TRACE_MODE_REAL_TIME|PROCESS_TRACE_MODE_EVENT_RECORD;
    log.EventRecordCallback=captureRecord;
    reader=OpenTraceW(&log);
    HANDLE worker=NULL;
    if (reader==INVALID_PROCESSTRACE_HANDLE) rc=GetLastError();
    DWORD wgc=0,gdi=0,dxgi=0;
    if (!rc) {
        wgc=enablePair(session,&provider,1,1,2);
        gdi=enablePair(session,&win32k,0x10000000000ULL,455,456);
        dxgi=enablePair(session,&dxg,1,1073,1078);
        if (wgc && gdi && dxgi) rc=wgc;
    }
    if (!rc) {
        worker=CreateThread(NULL,0,consumeCapture,NULL,0,NULL);
        if (!worker) rc=GetLastError();
    }
    if (!rc) {
        printf("READY %lu %lu %lu\n",wgc,gdi,dxgi);
        fflush(stdout);
        // Closing the parent input pipe on session end or parent exit stops this trace.
        HANDLE pipe=GetStdHandle(STD_INPUT_HANDLE);
        for (;;) {
            DWORD available=0;
            if (!PeekNamedPipe(pipe,NULL,0,NULL,&available,NULL) || available) break;
            if (WaitForSingleObject(worker,100)!=WAIT_TIMEOUT) { rc=ERROR_CANCELLED; break; }
        }
    }
    DWORD stop=ControlTraceW(session,NULL,p,EVENT_TRACE_CONTROL_STOP);
    if (reader!=INVALID_PROCESSTRACE_HANDLE) CloseTrace(reader);
    if (worker) {
        WaitForSingleObject(worker,3000);
        CloseHandle(worker);
    }
    return rc ? rc : stop;
}
