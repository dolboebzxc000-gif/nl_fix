import struct, sys
import pefile
from capstone import *
dll = sys.argv[1]
idx_rva = int(sys.argv[2],16); tmpl_rva = int(sys.argv[3],16)
data = open(dll, "rb").read()
pe = pefile.PE(dll, fast_load=True)
def off2rva(o):
    for s in pe.sections:
        if s.PointerToRawData <= o < s.PointerToRawData + s.SizeOfRawData:
            return s.VirtualAddress + (o - s.PointerToRawData)
    return None
pats={"rcx":"65488b0c2558000000","rax":"65488b042558000000","rbx":"65488b1c2558000000","rdx":"65488b142558000000"}
sites=[]
for name,h in pats.items():
    need=bytes.fromhex(h); start=0
    while True:
        i=data.find(need,start)
        if i<0: break
        sites.append((i,name)); start=i+1
sites.sort()
print("gs:[0x58] sites:", len(sites))
md=Cs(CS_ARCH_X86, CS_MODE_64)
for i,name in sites:
    rva=off2rva(i); lo=max(0,i-20)
    print(f"\nsite rva {rva:#x} reg {name}")
    for ins in md.disasm(data[lo:i+24], off2rva(lo)):
        mark = " <<<" if ins.address==rva else ""
        print(f"  {ins.address:#08x} {ins.bytes.hex():<20} {ins.mnemonic} {ins.op_str}{mark}")
