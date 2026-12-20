// Minimal sleeping host for mapper tests, with a vectored exception logger.
#include <intrin.h>
typedef unsigned long DWORD;
typedef unsigned long long QWORD;
typedef void* PVOID;
typedef void* HANDLE;
typedef long LONG;
typedef struct _EXCEPTION_POINTERS { PVOID ExceptionRecord; PVOID ContextRecord; } EXCEPTION_POINTERS;
typedef struct _MEMORY_BASIC_INFORMATION {
    PVOID BaseAddress; PVOID AllocationBase; DWORD AllocationProtect; DWORD __alignment1;
    QWORD RegionSize; DWORD State; DWORD Protect; DWORD Type; DWORD __alignment2;
} MEMORY_BASIC_INFORMATION;

__declspec(dllimport) void __stdcall Sleep(DWORD);
__declspec(dllimport) PVOID __stdcall AddVectoredExceptionHandler(unsigned long, PVOID);
__declspec(dllimport) HANDLE __stdcall CreateFileA(const char*, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) int __stdcall WriteFile(HANDLE, const void*, DWORD, DWORD*, PVOID);
__declspec(dllimport) int __stdcall CloseHandle(HANDLE);
__declspec(dllimport) DWORD __stdcall GetCurrentThreadId(void);
__declspec(dllimport) QWORD __stdcall VirtualQuery(PVOID, MEMORY_BASIC_INFORMATION*, QWORD);
__declspec(dllimport) HANDLE __stdcall GetCurrentProcess(void);
__declspec(dllimport) unsigned long __stdcall GetEnvironmentVariableA(const char*, char*, unsigned long);

static int g_logged = 0;

static char* put_hex(char* p, unsigned long long v) {
    static const char hx[] = "0123456789ABCDEF";
    *p++ = '0'; *p++ = 'x';
    int shift = 60;
    while (shift >= 0 && ((v >> shift) & 0xF) == 0) shift -= 4;
    if (shift < 0) { *p++ = '0'; return p; }
    for (; shift >= 0; shift -= 4) *p++ = hx[(v >> shift) & 0xF];
    return p;
}
static void out(const char* text) {
    char dir[320];
    DWORD dl = GetEnvironmentVariableA("TEMP", dir, (DWORD)sizeof(dir) - 32);
    if (!dl || dl >= (DWORD)sizeof(dir) - 32) return;
    char path[384];
    char* q = path;
    const char* ds = dir; while (*ds) *q++ = *ds++;
    ds = "\\nl_map_test\\host.log"; while (*ds) *q++ = *ds++;
    *q = 0;
    HANDLE h = CreateFileA(path, 4, 3, 0, 4, 0x80, 0);
    if (h == (HANDLE)-1) return;
    DWORD wrote = 0;
    DWORD n = 0; while (text[n]) n++;
    WriteFile(h, text, n, &wrote, 0);
    CloseHandle(h);
}
static LONG __stdcall veh(EXCEPTION_POINTERS* ep) {
    if (g_logged >= 2) return -1;
    g_logged++;
    if (!ep || !ep->ExceptionRecord) return -1;
    unsigned long long* er = (unsigned long long*)ep->ExceptionRecord;
    unsigned long long* ctx = (unsigned long long*)ep->ContextRecord;
    unsigned long long slots = __readgsqword(0x58);
    unsigned long long slot0 = 0, slot1 = 0;
    if (slots > 0x1000 && slots < 0x7FFFFFFFF000ull) {
        slot0 = ((unsigned long long*)slots)[0];
        slot1 = ((unsigned long long*)slots)[1];
    }
    unsigned long long tlsidx = 0;
    MEMORY_BASIC_INFORMATION mbi;
    unsigned long long rip = er[2];
    if (VirtualQuery((PVOID)rip, &mbi, sizeof(mbi))) {
        unsigned long long mb = (unsigned long long)mbi.AllocationBase;
        __try { tlsidx = *(unsigned int*)(mb + 0x3008); } __except (1) { tlsidx = 0xDEAD; }
    }
    char line[320]; char* p = line;
    const char* s = "exc code="; while (*s) *p++ = *s++;
    p = put_hex(p, er[0]);
    s = " rip="; while (*s) *p++ = *s++;
    p = put_hex(p, rip);
    s = " rw="; while (*s) *p++ = *s++;
    p = put_hex(p, er[4]);
    s = " data="; while (*s) *p++ = *s++;
    p = put_hex(p, er[5]);
    s = " rax="; while (*s) *p++ = *s++;
    p = put_hex(p, ctx ? ctx[0x78 / 8] : 0);
    s = " rsp="; while (*s) *p++ = *s++;
    p = put_hex(p, ctx ? ctx[0x98 / 8] : 0);
    s = " slots="; while (*s) *p++ = *s++;
    p = put_hex(p, slots);
    s = " slot0="; while (*s) *p++ = *s++;
    p = put_hex(p, slot0);
    s = " slot1="; while (*s) *p++ = *s++;
    p = put_hex(p, slot1);
    s = " tlsidx="; while (*s) *p++ = *s++;
    p = put_hex(p, tlsidx);
    *p++ = '\r'; *p++ = '\n'; *p = 0;
    out(line);
    return -1;
}
void __stdcall entry(void)
{
    AddVectoredExceptionHandler(1, (PVOID)veh);
    out("host up v5marker\r\n");
    for (;;) Sleep(200);
}
