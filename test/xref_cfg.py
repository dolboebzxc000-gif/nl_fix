import os
import pefile, capstone
p = os.path.join(os.environ["USERPROFILE"], r"Downloads\_nl_crack_tg\neverlose by @televensi.dll")
pe = pefile.PE(p, fast_load=True)
img = pe.get_memory_mapped_image(); base = pe.OPTIONAL_HEADER.ImageBase
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
def cstr(va):
    off = va - base
    end = img.find(b"\x00", off, off+80)
    return (img[off:end], end-off) if end >= 0 else (b"",0)
for va in (0x5ee011, 0x6003d9):
    raw, ln = cstr(base+va)
    print(hex(va), repr(raw), ln)
