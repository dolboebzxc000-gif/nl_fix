import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import nl_map, tls_lazy
dll = r"C:\path\to\neverlose by @televensi.dll"
li = nl_map.LocalImage(dll)
img0 = li.pe.get_memory_mapped_image()
tls = li.tls()
print("tls", tls)
regs = tls_lazy.used_tls_regs(img0, li.pe)
print("regs", regs)
total = tls["template_size"] + tls["zero_fill"]
shift = tls_lazy.tls_block_shift(total)
print("total", total, "shift", shift, "blocks", tls_lazy.tls_block_count(shift))
img = bytearray(img0)
getters = {r: 0x180000000 + i * 0x1000 for i, r in enumerate(regs)}
n = tls_lazy.patch_tls_accessors(img, li.pe, 0x180000000, getters)
diff = [(i, a, b) for i, (a, b) in enumerate(zip(img0, img)) if a != b]
print("sites", n, "bytes changed", len(diff))
for reg in regs:
    print("  %s getter len %d" % (reg, len(tls_lazy.build_tls_getter(1, 0x1808b23c0, total, reg,
                                                                   arena=0x1000000, block_shift=shift))))
