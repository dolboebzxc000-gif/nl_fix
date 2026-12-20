import pefile,sys
pe=pefile.PE(sys.argv[1], fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
for d in pe.DIRECTORY_ENTRY_IMPORT:
    names=[ (i.name.decode() if i.name else f"ord{i.ordinal}") for i in d.imports]
    hits=[n for n in names if any(k in n for k in ("Thread","Tls","Create","Rtl"))]
    print(d.dll.decode(), len(names), "->", hits)
