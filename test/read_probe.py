import sys, os
sys.path.insert(0, "nl_fix")
import nl_map, ctypes as C
print("RemoteProc attrs ok")
pid = int(sys.argv[1])
rp = nl_map.RemoteProc(pid, lambda m: print("log", m))
print("handle", rp.handle, type(rp.handle))
print("heap", hex(rp.get_heap))
try:
    print("read ok", rp.read(rp.get_heap, 8).hex())
except Exception as e:
    print("read fail", repr(e))
