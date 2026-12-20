import sys
sys.path.insert(0, "nl_fix")
import tls_lazy
from capstone import *
md = Cs(CS_ARCH_X86, CS_MODE_64)
for reg in ("rbx", "rax"):
    code = tls_lazy.build_tls_getter(1, 0x3333333333333333, 40, reg,
                                     arena=0x777777777000 + 0x1000, block_shift=6,
                                     probe_va=0x888888888000)
    print("=== %s len %d" % (reg, len(code)))
    for ins in md.disasm(code, 0x180000000):
        print("  %#x %-18s %s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
