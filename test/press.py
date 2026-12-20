import ctypes as C, time
u = C.windll.user32
VK_INSERT = 0x2D
u.keybd_event(VK_INSERT, 0, 0, 0)
time.sleep(0.05)
u.keybd_event(VK_INSERT, 0, 2, 0)
time.sleep(1.2)
print("sent insert")
