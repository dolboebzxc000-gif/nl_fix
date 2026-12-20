import pefile, sys
pe = pefile.PE(sys.argv[1], fast_load=True); pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
want = int(sys.argv[2], 16)
best=None
for e in pe.DIRECTORY_ENTRY_EXPORT.symbols:
    if e.address and e.address <= want:
        if best is None or e.address > best[0]:
            best=(e.address, e.name.decode() if e.name else f"ord{e.ordinal}")
print("nearest export below", hex(want), ":", hex(best[0]), best[1], "offset +", hex(want-best[0]))
