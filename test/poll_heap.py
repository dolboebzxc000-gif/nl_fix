import sys, ctypes as C, time, subprocess, os
from ctypes import wintypes as W
sys.path.insert(0, "nl_fix")
import nl_map
k=C.WinDLL("kernel32")
def poll(pid, log, t0):
    rp = nl_map.RemoteProc(pid, lambda m: None)
    heap = rp.remote_call(rp.get_heap)
    hv = rp.export(rp.module_base("kernel32.dll"), "HeapValidate")
    print("heap %#x hv %#x" % (heap, hv), flush=True)
    while True:
        ok = rp.remote_call(hv, heap, 0, 0)
        print("%.2f validate=%s" % (time.time()-t0, ok), flush=True)
        time.sleep(0.25)
        if time.time()-t0 > 3 and ok == 0:
            break
