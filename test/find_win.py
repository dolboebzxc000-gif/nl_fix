import ctypes, ctypes.wintypes as w
u=ctypes.WinDLL("user32",use_last_error=True)
EnumWindows=u.EnumWindows; EnumWindows.argtypes=[ctypes.WINFUNCTYPE(ctypes.c_bool,w.HWND,w.LPARAM),w.LPARAM]
u.GetWindowTextW.argtypes=[w.HWND,w.LPWSTR,ctypes.c_int]
u.GetClassNameW.argtypes=[w.HWND,w.LPWSTR,ctypes.c_int]
u.GetWindowThreadProcessId.argtypes=[w.HWND,ctypes.POINTER(w.DWORD)]
u.IsWindowVisible.argtypes=[w.HWND]
cs2=[p.th32ProcessID for p in []]
import subprocess, json
out=subprocess.run(["powershell","-NoProfile","-Command","(Get-Process cs2).Id"],capture_output=True,text=True).stdout.strip()
pid=int(out) if out else 0
res=[]
def cb(h,l):
    ln=u.GetWindowTextLengthW(h)
    t=ctypes.create_unicode_buffer(ln+1); u.GetWindowTextW(h,t,ln+1)
    c=ctypes.create_unicode_buffer(256); u.GetClassNameW(h,c,256)
    p=w.DWORD(0); u.GetWindowThreadProcessId(h,ctypes.byref(p))
    if p.value==pid and u.IsWindowVisible(h):
        res.append((h,t.value,c.value))
    return True
EnumWindows(ctypes.WINFUNCTYPE(ctypes.c_bool,w.HWND,w.LPARAM)(cb),0)
for h,t,c in res: print(f"{h:#x} [{c}] {t!r}")
print("pid",pid,"count",len(res))
