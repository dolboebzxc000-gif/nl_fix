import pefile, capstone, bisect
pe = pefile.PE(r"C:\Windows\System32\ntdll.dll", fast_load=True)
pe.parse_data_directories()
sym=[(e.address, e.name.decode() if e.name else "#%d"%e.ordinal) for e in pe.DIRECTORY_ENTRY_EXPORT.symbols]
sym.sort(); addrs=[s[0] for s in sym]
img=pe.get_memory_mapped_image(); md=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
rva=0x1176E5
i=bisect.bisect_right(addrs, rva)-1
print("RVA %#x -> %s (+%#x)" % (rva, sym[i][1], rva-sym[i][0]))
for ins in md.disasm(img[rva-0x30:rva+0x20], rva-0x30):
    print("  %#x %-18s %s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
