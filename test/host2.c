// LoadLibrary host for the benign test DLL; used to compare against manual mapping.
typedef unsigned long DWORD;
typedef void* HMODULE;
__declspec(dllimport) HMODULE __stdcall LoadLibraryA(const char*);
__declspec(dllimport) void __stdcall Sleep(DWORD);

void __stdcall entry(void)
{
    LoadLibraryA("mapme.dll");
    for (;;) Sleep(200);
}
