import ctypes as C, subprocess, time, sys, os
from ctypes import wintypes as W
sys.path.insert(0, "nl_fix")
import nl_map
k=C.WinDLL("kernel32", use_last_error=True)
k.DebugActiveProcess.argtypes=[W.DWORD]; k.DebugActiveProcess.restype=W.BOOL
k.WaitForDebugEvent.argtypes=[C.c_void_p,W.DWORD]; k.WaitForDebugEvent.restype=W.BOOL
k.ContinueDebugEvent.argtypes=[W.DWORD,W.DWORD,W.DWORD]; k.ContinueDebugEvent.restype=W.BOOL
k.GetThreadContext.argtypes=[C.c_void_p,C.c_void_p]; k.GetThreadContext.restype=W.BOOL
k.OpenThread.restype=C.c_void_p; k.OpenThread.argtypes=[W.DWORD,W.BOOL,W.DWORD]
def u32(b,o): return int.from_bytes(b[o:o+4],"little")
def u64(b,o): return int.from_bytes(b[o:o+8],"little")
REGS={"Rax":0x78,"Rcx":0x80,"Rdx":0x88,"Rbx":0x90,"Rsp":0x98,"Rbp":0xA0,"Rsi":0xA8,"Rdi":0xB0,
      "R8":0xB8,"R9":0xC0,"R10":0xC8,"R11":0xD0,"R12":0xD8,"R13":0xE0,"R14":0xE8,"R15":0xF0,"Rip":0xF8}
host=subprocess.Popen([r"nl_fix\test\host.exe"], cwd=os.getcwd())
time.sleep(0.6)
r=subprocess.run([sys.executable, r"nl_fix\nl_map.py","--process","host.exe","--dll",r"nl_fix\test\mapme.dll","--verify-seconds","0"], capture_output=True, text=True)
print("mapper rc", r.returncode, flush=True)
time.sleep(0.4)
if not k.DebugActiveProcess(host.pid):
    print("attach failed", C.get_last_error()); host.kill(); sys.exit(1)
print("attached", flush=True)
raw=(C.c_ubyte*160)(); t0=time.time(); n=0
while time.time()-t0 < 20:
    if not k.WaitForDebugEvent(C.byref(raw), 1500):
        continue
    b=bytes(raw); code=u32(b,0); pid=u32(b,4); tid=u32(b,8); n+=1
    if code==1:
        exccode=u32(b,16); addr=u64(b,32); npar=u32(b,40)
        params=[u64(b,48+8*i) for i in range(min(npar,4))]
        if exccode in (0xC0000005,0xC00000FD,0xC0000409,0xC000001D):
            h=k.OpenThread(0x1FFFFF, False, tid)
            buf=(C.c_ubyte*0x4D0)(); C.c_uint32.from_buffer(buf,0x30).value=0x0010000B
            ok=h and k.GetThreadContext(C.c_void_p(h), C.byref(buf))
            rb=bytes(buf)
            print("EXC tid=%d code=%08x addr=%#x params=%s" % (tid, exccode, addr, [hex(x) for x in params]), flush=True)
            if ok:
                print("    " + " ".join("%s=%#x" % (nm, u64(rb,o)) for nm,o in REGS.items()), flush=True)
                rp=nl_map.RemoteProc(pid, lambda m: None)
                rsp=u64(rb,0x98); rip=u64(rb,0xF8)
                for d in (0, 8, 0x10, 0x18):
                    try: print("    [rsp%+#x]=%#x" % (d, u64(rp.read(rsp+d,8),0)), flush=True)
                    except OSError: pass
                try: print("    rip-16:", rp.read(rip-16,32).hex(), flush=True)
                except OSError: pass
            k.ContinueDebugEvent(pid,tid,0x80000001)
            break
        print("exc %08x at %#x tid %d" % (exccode, addr, tid), flush=True)
        k.ContinueDebugEvent(pid,tid,0x00010002)
    else:
        k.ContinueDebugEvent(pid,tid,0x00010002)
print("events", n, "alive", host.poll() is None, flush=True)
if host.poll() is not None: print("exit 0x%08X" % (host.returncode & 0xFFFFFFFF), flush=True)
host.kill()
