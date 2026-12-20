import sys, re
import pefile
from capstone import *
dll=sys.argv[1]; data=open(dll,"rb").read(); pe=pefile.PE(dll, fast_load=True)
def o2r(o):
    for s in pe.sections:
        if s.PointerToRawData<=o<s.PointerToRawData+s.SizeOfRawData:
            return s.VirtualAddress+(o-s.PointerToRawData)
    return None
def r2o(r):
    for s in pe.sections:
        if s.VirtualAddress<=r<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData):
            return s.PointerToRawData+(r-s.VirtualAddress)
    return None
md=Cs(CS_ARCH_X86,CS_MODE_64)
need=bytes.fromhex("65488b042558000000")
sites=[]; s=0
while True:
    i=data.find(need,s)
    if i<0: break
    sites.append(i); s=i+1
print("sites:",len(sites))
for i in sites:
    rva=o2r(i)
    lo=max(0,i-12)
    ins_list=list(md.disasm(data[lo:i+40], o2r(lo)))
    print(f"\n== {rva:#x}")
    n=0
    for ins in ins_list:
        if ins.address < rva-10: continue
        flag=" <<<" if ins.address==rva else ""
        print(f"  {ins.address:#08x} {ins.bytes.hex():<22} {ins.mnemonic} {ins.op_str}{flag}")
        n+=1
        if n>5: break
