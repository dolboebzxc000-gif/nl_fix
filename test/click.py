import ctypes as C, time
u = C.windll.user32
def click(x, y):
    u.SetCursorPos(x, y); time.sleep(0.15)
    u.mouse_event(0x0002, 0, 0, 0, 0); time.sleep(0.06)
    u.mouse_event(0x0004, 0, 0, 0, 0); time.sleep(0.05)
click(630, 335)
time.sleep(0.9)
print("clicked cloud tab")
