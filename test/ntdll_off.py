import pefile, capstone, struct
pe = pefile.PE(r"C:\Windows\System32\ntdll.dll", fast_load=True)
pe.parse_data_directories()
rva = 0x120c80
sym = []
for e in pe.DIRECTORY_ENTRY_EXPORT.symbols:
    sym.append((e.address, e.name.decode() if e.name else "", e.ordinal))
sym.sort()
import bisect
addrs = [s[0] for s in sym]
i = bisect.bisect_right(addrs, rva) - 1
print("nearest export:", sym[i])
img = pe.get_memory_mapped_image()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
start = max(0, rva - 0x40)
code = img[start:rva+0x40]
for ins in md.disasm(code, start):
    mark = " <== " if ins.address == rva else " "
    print("%s%#x %-20s %s %s" % (mark, ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
