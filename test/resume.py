import ctypes as C, time
u = C.windll.user32
u.keybd_event(0x1B, 0, 0, 0); time.sleep(0.06); u.keybd_event(0x1B, 0, 2, 0)
time.sleep(0.8)
print("sent esc")
