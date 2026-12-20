import ctypes as C, time
u = C.windll.user32
u.SetCursorPos(770, 336)
for i in range(6):
    time.sleep(0.25)
    u.SetCursorPos(770 + (i % 2), 336)
print("hovered pill")
