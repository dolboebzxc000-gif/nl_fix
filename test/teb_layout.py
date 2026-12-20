import sys, ctypes as C
from ctypes import wintypes as W
sys.path.insert(0, "nl_fix")
import nl_map
k=C.WinDLL("kernel32"); ntdll=C.WinDLL("ntdll")
k.OpenThread.restype=C.c_void_p; k.OpenThread.argtypes=[W.DWORD,W.BOOL,W.DWORD]
k.CreateToolhelp32Snapshot.restype=C.c_void_p; k.CreateToolhelp32Snapshot.argtypes=[W.DWORD,W.DWORD]
class TE(C.Structure):
    _fields_=[("dwSize",W.DWORD),("cntUsage",W.DWORD),("th32ThreadID",W.DWORD),("th32OwnerProcessID",W.DWORD),
              ("tpBasePri",C.c_long),("tpDeltaPri",C.c_long),("dwFlags",W.DWORD)]
k.Thread32First.argtypes=[C.c_void_p,C.c_void_p]; k.Thread32Next.argtypes=[C.c_void_p,C.c_void_p]
pid=int(sys.argv[1])
rp=nl_map.RemoteProc(pid, lambda m: None)
peb=rp.query_peb()
snap=k.CreateToolhelp32Snapshot(4,0); te=TE(); te.dwSize=C.sizeof(te); tid=None
if k.Thread32First(C.c_void_p(snap), C.byref(te)):
    while True:
        if te.th32OwnerProcessID==pid: tid=te.th32ThreadID; break
        if not k.Thread32Next(C.c_void_p(snap), C.byref(te)): break
k.CloseHandle(C.c_void_p(snap))
hth=k.OpenThread(0x0040, False, tid)
tb=(C.c_ubyte*0x40)(); ntdll.NtQueryInformationThread(C.c_void_p(hth),0,C.byref(tb),0x30,None)
teb=int.from_bytes(bytes(tb)[8:16],"little")
print("pid %d tid %d teb %#x peb %#x" % (pid, tid, teb, peb))
for off in (0x50, 0x58, 0x60):
    v=int.from_bytes(rp.read(teb+off,8),"little")
    print("  teb+%#x = %#x" % (off, v))
pb=rp.read(peb, 0x80)
print("peb bytes:", pb.hex())
print("peb+0x10 (ImageBaseAddress):", hex(int.from_bytes(rp.read(peb+0x10,8),"little")))
