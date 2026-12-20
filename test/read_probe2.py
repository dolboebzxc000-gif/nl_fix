import sys, ctypes as C
sys.path.insert(0, "nl_fix")
import nl_map
pid=int(sys.argv[1])
rp=nl_map.RemoteProc(pid, lambda m: None)
for size in (8, 0x1000):
    try:
        d = rp.read(rp.get_heap, size)
        print("read", size, "ok", len(d))
    except Exception as e:
        print("read", size, "fail", repr(e))
import inspect
src = inspect.getsource(nl_map.RemoteProc.read)
print(src)
