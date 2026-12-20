import sys, struct
from capstone import *
data=open(sys.argv[1],"rb").read()
import pefile
pe=pefile.PE(sys.argv[1], fast_load=True)
md=Cs(CS_ARCH_X86,CS_MODE_64)
def o2r(o):
    for s in pe.sections:
        if s.PointerToRawData<=o<s.PointerToRawData+s.SizeOfRawData: return s.VirtualAddress+(o-s.PointerToRawData)
    return None
idx=bytes.fromhex("65488b")
s=0;hits=[]
while True:
    i=data.find(idx,s)
    if i<0: break
    hits.append(i); s=i+1
print("gs movs:",len(hits))
for i in hits[:12]:
    print(hex(o2r(i)))
    for ins in md.disasm(data[i:i+16], o2r(i)):
        print("   ",ins.mnemonic,ins.op_str); break
