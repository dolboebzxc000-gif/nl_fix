import sys, ctypes as C, traceback
sys.path.insert(0, "nl_fix")
import nl_map
pid=int(sys.argv[1])
rp=nl_map.RemoteProc(pid, lambda m: None)
try:
    print(hex(rp.export("ntdll.dll","RtlSizeHeap")))
except Exception:
    tb = sys.exc_info()[2]
    while tb:
        f = tb.tb_frame
        print("FRAME", f.f_code.co_name, "line", tb.tb_lineno)
        for nm in ("addr","size","base","buf","got","self","table"):
            if nm in f.f_locals: print("   ", nm, "=", repr(f.f_locals[nm])[:120])
        tb = tb.tb_next
