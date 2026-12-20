import os
import ctypes as C, ctypes.wintypes as W
from PIL import Image
u = C.windll.user32; g = C.windll.gdi32
hwnd = u.GetForegroundWindow()
r = W.RECT(); u.GetClientRect(hwnd, C.byref(r)); w, h = r.right, r.bottom
hdc = u.GetDC(hwnd)
mdc = g.CreateCompatibleDC(hdc)
bmp = g.CreateCompatibleBitmap(hdc, w, h)
g.SelectObject(mdc, bmp)

class BITMAPINFOHEADER(C.Structure):
    _fields_ = [("biSize", C.c_uint32), ("biWidth", C.c_int32), ("biHeight", C.c_int32),
                ("biPlanes", C.c_uint16), ("biBitCount", C.c_uint16), ("biCompression", C.c_uint32),
                ("biSizeImage", C.c_uint32), ("biXPelsPerMeter", C.c_int32), ("biYPelsPerMeter", C.c_int32),
                ("biClrUsed", C.c_uint32), ("biClrImportant", C.c_uint32)]

ok_pw = u.PrintWindow(hwnd, mdc, 2)  # PW_RENDERFULLCONTENT
print("PrintWindow", ok_pw)
bi = BITMAPINFOHEADER(); bi.biSize = C.sizeof(bi); bi.biWidth = w; bi.biHeight = -h; bi.biPlanes = 1; bi.biBitCount = 32; bi.biCompression = 0
buf = C.create_string_buffer(w*h*4)
g.GetDIBits(mdc, bmp, 0, h, buf, C.byref(bi), 0)
img = Image.frombuffer("RGBA", (w, h), buf, "raw", "BGRA", 0, 1)
ext = img.convert("RGB").getextrema()
print("extrema", ext)
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "shot.png")
img.save(out); print(out)
