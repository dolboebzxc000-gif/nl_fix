import ctypes as C, ctypes.wintypes as W, time, os
u = C.windll.user32
hwnd = u.GetForegroundWindow()
pid = W.DWORD()
u.GetWindowThreadProcessId(hwnd, C.byref(pid))
name = ""
try:
    import subprocess
    name = subprocess.check_output(["tasklist","/FI",f"PID eq {pid.value}","/FO","CSV","/NH"], text=True, errors="replace").strip().split(",")[0]
except Exception as e:
    name = "?"
print("fg hwnd", hex(hwnd), "pid", pid.value, "proc", name)
# window rects
r = W.RECT(); u.GetWindowRect(hwnd, C.byref(r)); print("window rect", r.left, r.top, r.right, r.bottom, "size", r.right-r.left, r.bottom-r.top)
cr = W.RECT(); u.GetClientRect(hwnd, C.byref(cr)); print("client size", cr.right, cr.bottom)
