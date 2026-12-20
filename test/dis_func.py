import struct, sys
import pefile
from capstone import *
dll=sys.argv[1]; rva_start=int(sys.argv[2],16); rva_end=int(sys.argv[3],16)
data=open(dll,"rb").read(); pe=pefile.PE(dll, fast_load=True)
def r2o(r):
    for s in pe.sections:
        if s.VirtualAddress<=r<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData):
            return s.PointerToRawData+(r-s.VirtualAddress)
    return None
def rd(r,n):
    o=r2o(r)
    return data[o:o+n] if o is not None else None
md=Cs(CS_ARCH_X86,CS_MODE_64); md.detail=True
for ins in md.disasm(rd(rva_start,rva_end-rva_start), rva_start):
    line=f"{ins.address:#08x} {ins.bytes.hex():<24} {ins.mnemonic} {ins.op_str}"
    if ins.mnemonic=="lea" and "rip" in ins.op_str:
        disp=ins.disp
        tgt=ins.address+ins.size+disp
        s=rd(tgt,64)
        txt=""
        if s:
            s2=s.split(b"\0")[0]
            if all(32<=c<127 for c in s2) and len(s2)>2: txt=" = "+repr(s2.decode())
        line+=f"   -> {tgt:#x}{txt}"
    elif ins.mnemonic in ("cmp","mov") and "rip" in ins.op_str:
        tgt=ins.address+ins.size+ins.disp
        s=rd(tgt,16)
        line+=f"   -> {tgt:#x} {s.hex() if s else '??'}"
    print(line)
