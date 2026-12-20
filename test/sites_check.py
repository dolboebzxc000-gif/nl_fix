import sys, re
sys.path.insert(0, "nl_fix")
import pefile, tls_lazy
from capstone import *
pe = pefile.PE(r"nl_fix\test\mapme.dll", fast_load=True)
pe.parse_data_directories()
img = pe.get_memory_mapped_image()
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = False
starts = {}
for s in pe.sections:
    if not (s.Characteristics & 0x20000000): continue
    va = s.VirtualAddress
    data = img[va:va+max(s.Misc_VirtualSize, s.SizeOfRawData)]
    n = 0
    for ins in md.disasm(data, va):
        starts[ins.address] = (ins.mnemonic + " " + ins.op_str, ins.size)
        n += 1
print("real gs sites:")
for reg, pat in tls_lazy.TLS_GS_PATTERNS.items():
    off = img.find(pat)
    while off >= 0:
        hit = ("REAL " + starts[off][0]) if off in starts else "MID-INSTRUCTION (not a boundary)"
        print("  %s %#x %s" % (reg, off, hit))
        off = img.find(pat, off+1)
print("total decoded", len(starts))