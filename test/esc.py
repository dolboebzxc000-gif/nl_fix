import ctypes as C, time
u = C.windll.user32
VK_ESC = 0x1B
u.keybd_event(VK_ESC, 0, 0, 0); time.sleep(0.05); u.keybd_event(VK_ESC, 0, 2, 0)
time.sleep(0.6)
print("esc")
