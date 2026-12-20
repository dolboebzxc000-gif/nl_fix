import ctypes as C, subprocess, time, sys, os
from ctypes import wintypes as W
sys.path.insert(0, "nl_fix")
import nl_map
k=C.WinDLL("kernel32"); ntdll=C.WinDLL("ntdll")
k.OpenProcess.restype=C.c_void_p; k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD]
k.CreateToolhelp32Snapshot.restype=C.c_void_p; k.CreateToolhelp32Snapshot.argtypes=[W.DWORD,W.DWORD]
class TE(C.Structure):
    _fields_=[("dwSize",W.DWORD),("cntUsage",W.DWORD),("th32ThreadID",W.DWORD),("th32OwnerProcessID",W.DWORD),
              ("tpBasePri",C.c_long),("tpDeltaPri",C.c_long),("dwFlags",W.DWORD)]
k.Thread32First.argtypes=[C.c_void_p,C.c_void_p]; k.Thread32Next.argtypes=[C.c_void_p,C.c_void_p]
host=subprocess.Popen([r"nl_fix\test\host.exe"], cwd=os.getcwd())
time.sleep(0.6)
r=subprocess.run([sys.executable, r"nl_fix\nl_map.py","--process","host.exe","--dll",r"nl_fix\test\mapme.dll","--verify-seconds","0"], capture_output=True, text=True)
print("mapper rc", r.returncode, "alive", host.poll() is None, flush=True)
print(r.stdout[-600:], flush=True)
rp=nl_map.RemoteProc(host.pid, lambda m: None)
heap=rp.remote_call(rp.get_heap)
size_fn=rp.export("ntdll.dll","RtlSizeHeap")
print("heap %#x rtl_size_heap %#x" % (heap, size_fn), flush=True)
snap=k.CreateToolhelp32Snapshot(4,0); te=TE(); te.dwSize=C.sizeof(te); tids=[]
if k.Thread32First(C.c_void_p(snap), C.byref(te)):
    while True:
        if te.th32OwnerProcessID==host.pid: tids.append(te.th32ThreadID)
        if not k.Thread32Next(C.c_void_p(snap), C.byref(te)): break
k.CloseHandle(C.c_void_p(snap))
for tid in tids:
    hth=k.OpenThread(0x0040, False, tid)
    if not hth: continue
    tb=(C.c_ubyte*0x40)(); st=ntdll.NtQueryInformationThread(C.c_void_p(hth), 0, C.byref(tb), 0x30, None)
    k.CloseHandle(C.c_void_p(hth))
    if st!=0: print("query fail", hex(st & 0xFFFFFFFF)); continue
    teb=int.from_bytes(bytes(tb)[8:16],"little")
    arr=int.from_bytes(rp.read(teb+0x58,8),"little")
    slot0=int.from_bytes(rp.read(arr,8),"little")
    slot1=int.from_bytes(rp.read(arr+8,8),"little")
    sz=rp.remote_call(size_fn, heap, 0, arr)
    hsize=rp.remote_call(size_fn, heap, 0x2, arr) if False else 0
    print("tid %d teb %#x arr %#x size_heap=%s slot0=%#x slot1=%#x" % (tid, teb, arr, hex(sz), slot0, slot1), flush=True)
    try:
        raw=rp.read(arr-0x10, 0x30); print("   hdr:", raw.hex(), flush=True)
    except OSError as e: print("   hdr fail", e)
host.kill()