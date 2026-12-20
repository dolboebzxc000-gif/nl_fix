import ctypes as C, time
u = C.windll.user32
def click(x, y):
    u.SetCursorPos(x, y); time.sleep(0.2)
    u.mouse_event(0x0002, 0, 0, 0, 0); time.sleep(0.06)
    u.mouse_event(0x0004, 0, 0, 0, 0); time.sleep(0.2)
click(505, 137)
time.sleep(1.0)
VK_INSERT = 0x2D
u.keybd_event(VK_INSERT, 0, 0, 0); time.sleep(0.05); u.keybd_event(VK_INSERT, 0, 2, 0)
time.sleep(0.8)
print("restored")
