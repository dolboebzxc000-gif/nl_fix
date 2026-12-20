import sys, ctypes as C
from ctypes import wintypes as W
sys.path.insert(0, "nl_fix")
import nl_map
k=C.WinDLL("kernel32"); ntdll=C.WinDLL("ntdll")
k.GetProcAddress.restype=C.c_void_p; k.GetProcAddress.argtypes=[C.c_void_p, C.c_char_p]
k.GetModuleHandleW.restype=C.c_void_p; k.GetModuleHandleW.argtypes=[W.LPCWSTR]
kb=k.GetModuleHandleW("kernel32.dll"); nb=k.GetModuleHandleW("ntdll.dll")
for mod, mh in (("kernel32", kb), ("ntdll", nb)):
    for fn in ("GetProcessHeap","RtlAllocateHeap","RtlSizeHeap"):
        a=k.GetProcAddress(C.c_void_p(mh), fn.encode())
        if a: print("local %s!%s = %#x" % (mod, fn, a))
pid=int(sys.argv[1])
rp=nl_map.RemoteProc(pid, lambda m: None)
print("rp.get_heap  %#x" % rp.get_heap)
print("rp.rtl_alloc %#x" % rp.rtl_alloc)
nb2=rp.module_base("ntdll.dll"); kb2=rp.module_base("kernel32.dll")
print("remote ntdll base %#x kernel32 base %#x" % (nb2, kb2))
print("remote export RtlAllocateHeap %#x" % rp.export(nb2,"RtlAllocateHeap"))
print("remote export GetProcessHeap %#x" % rp.export(kb2,"GetProcessHeap"))
