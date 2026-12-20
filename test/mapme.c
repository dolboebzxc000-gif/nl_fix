// Test DLL for nl_map.py: no CRT, kernel32 imports (one of them a forwarder),
// one __declspec(thread) variable and one TLS callback. Writes a log to
// %TEMP%\\nl_map_test\\mapme.log
#include <intrin.h>
typedef unsigned long DWORD;
typedef void* PVOID;
typedef void* HANDLE;
typedef void* HMODULE;
#define NTAPI __stdcall

__declspec(dllimport) HANDLE __stdcall CreateFileA(const char*, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) int __stdcall WriteFile(HANDLE, const void*, DWORD, DWORD*, PVOID);
__declspec(dllimport) int __stdcall CloseHandle(HANDLE);
__declspec(dllimport) DWORD __stdcall GetCurrentThreadId(void);
__declspec(dllimport) DWORD __stdcall GetCurrentProcessId(void);
__declspec(dllimport) unsigned long long __stdcall GetTickCount64(void);
// forwarded by kernel32.dll to NTDLL.RtlAcquireSRWLockShared
__declspec(dllimport) void __stdcall AcquireSRWLockShared(void*);
__declspec(dllimport) void __stdcall ReleaseSRWLockShared(void*);
__declspec(dllimport) PVOID __stdcall TlsGetValue(DWORD);
__declspec(dllimport) int __stdcall TlsSetValue(DWORD, PVOID);
__declspec(dllimport) HANDLE __stdcall CreateThread(void*, unsigned long long, DWORD (__stdcall*)(void*), void*, DWORD, DWORD*);
__declspec(dllimport) void __stdcall Sleep(DWORD);
__declspec(dllimport) unsigned long __stdcall GetEnvironmentVariableA(const char*, char*, unsigned long);

__declspec(dllexport) unsigned long _tls_index = 0; // lld-link needs this without a CRT
__declspec(thread) int g_tls = 0x5EED;
static DWORD g_cb_tid = 0;
static unsigned long long g_lock = 0;
static int g_fake_tls = 0x1234;

static char* put_hex(char* p, unsigned long long v) {
    static const char hx[] = "0123456789ABCDEF";
    *p++ = '0'; *p++ = 'x';
    int shift = 60;
    while (shift >= 0 && ((v >> shift) & 0xF) == 0) shift -= 4;
    if (shift < 0) { *p++ = '0'; return p; }
    for (; shift >= 0; shift -= 4) *p++ = hx[(v >> shift) & 0xF];
    return p;
}
static char* put_dec(char* p, unsigned long long v) {
    char tmp[24]; int n = 0;
    if (!v) { *p++ = '0'; return p; }
    while (v) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
    while (n) *p++ = tmp[--n];
    return p;
}
static void logline(const char* tag, unsigned long long a, unsigned long long b) {
    char line[512]; char* p = line;
    const char* s = tag; while (*s) *p++ = *s++;
    *p++ = ' '; p = put_hex(p, a); *p++ = ' '; p = put_dec(p, b);
    *p++ = '\r'; *p++ = '\n';
    char dir[320];
    DWORD dl = GetEnvironmentVariableA("TEMP", dir, (DWORD)sizeof(dir) - 32);
    if (!dl || dl >= (DWORD)sizeof(dir) - 32) return;
    char path[384]; char* q = path;
    const char* ds = dir; while (*ds) *q++ = *ds++;
    ds = "\\nl_map_test\\mapme.log"; while (*ds) *q++ = *ds++;
    *q = 0;
    HANDLE h = CreateFileA(path, 4, 3, 0, 4, 0x80, 0);
    if (h == (HANDLE)-1) return;
    DWORD wrote = 0;
    WriteFile(h, line, (DWORD)(p - line), &wrote, 0);
    CloseHandle(h);
}
static DWORD __stdcall Worker(void* arg) {
    (void)arg;
    logline("wkS", GetCurrentThreadId(), 0);   // no TLS touch here
    Sleep(6000);
    logline("wkX", 1, 2);   // proves the thread is alive after the sleep
    logline("wkT", __readgsqword(0x58), GetCurrentThreadId());  // first TLS touch after sleep
    unsigned long long slots = __readgsqword(0x58);
    logline("wk0", slots, GetCurrentThreadId());
    int v = g_tls;                       // static TLS access in a late thread
    logline("wk1", (unsigned long long)(unsigned)v, slots);
    g_tls = v + 7;
    logline("wk2", (unsigned long long)(unsigned)g_tls, 0);
    return 0;
}

__declspec(dllexport) void NTAPI TestTlsCb(PVOID base, DWORD reason, PVOID reserved) {
    (void)reserved;
    g_cb_tid = GetCurrentThreadId();
    logline("tlscb", (unsigned long long)base, reason);
}
#pragma section(".CRT$XLB", long, read)
__declspec(allocate(".CRT$XLB")) void (NTAPI *g_tls_cb_ptr)(PVOID, DWORD, PVOID) = TestTlsCb;

typedef struct {
    unsigned long long StartAddressOfRawData;
    unsigned long long EndAddressOfRawData;
    unsigned long long AddressOfIndex;
    unsigned long long AddressOfCallBacks;
    unsigned long Characteristics;
    unsigned long SizeOfZeroFill;
    unsigned long Alignment;
} TLS_DIRECTORY64;

#pragma section(".tls", long, read, write)
#pragma section(".tls$ZZZ", long, read, write)
#pragma section(".CRT$XLA", long, read)
#pragma section(".CRT$XLZ", long, read)
__declspec(allocate(".tls")) char _tls_start = 0;
__declspec(allocate(".tls$ZZZ")) char _tls_end = 0;
__declspec(allocate(".CRT$XLA")) void* __xl_a = 0;
__declspec(allocate(".CRT$XLZ")) void* __xl_z = 0;

__declspec(allocate(".rdata")) const TLS_DIRECTORY64 _tls_used = {
    (unsigned long long)&_tls_start, (unsigned long long)&_tls_end,
    (unsigned long long)&_tls_index, (unsigned long long)&g_tls_cb_ptr, 0, 0, 0
};
#pragma comment(linker, "/include:_tls_used")

int __stdcall DllMain(HMODULE mod, DWORD reason, PVOID reserved) {
    (void)reserved;
    if (reason == 1) {
        unsigned long ti = _tls_index;
        logline("m0", (unsigned long long)mod, GetCurrentThreadId());
        void** slots = (void**)__readgsqword(0x58);
        logline("m1", (unsigned long long)slots, ti);
        void* cur = TlsGetValue(ti);
        logline("t0", (unsigned long long)cur, GetCurrentThreadId());
        if (!cur) {
            int ok = TlsSetValue(ti, &g_fake_tls);
            logline("t1", (unsigned long long)ok, (unsigned long long)slots[ti]);
        }
        unsigned long long teb = __readgsqword(0x30);
        unsigned long long sl2 = __readgsqword(0x58);
        logline("p0", teb, sl2);
        logline("p1", ((unsigned long long*)(teb + 0x1480))[1], ((unsigned long long*)sl2)[1]);
        void* cur2 = TlsGetValue(ti);
        logline("p2", (unsigned long long)cur2, ((unsigned long long*)sl2)[1]);
        int t = g_tls;
        logline("m2", (unsigned long long)(unsigned)t, g_cb_tid);
        AcquireSRWLockShared(&g_lock);
        logline("m3", (unsigned long long)&g_lock, GetTickCount64());
        ReleaseSRWLockShared(&g_lock);
        logline("m4", (unsigned long long)&g_lock, GetCurrentProcessId());
        logline("attach_pid", GetCurrentProcessId(), 0);
        DWORD wtid = 0;
        HANDLE wth = CreateThread(0, 0, Worker, 0, 0, &wtid);
        logline("wk3", (unsigned long long)wth, wtid);
    } else if (reason == 0) {
        logline("detach", (unsigned long long)mod, GetCurrentThreadId());
    }
    return 1;
}