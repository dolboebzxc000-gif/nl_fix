import sys
from capstone import *
import pefile
path=sys.argv[1]; pe=pefile.PE(path)
data=pe.get_memory_mapped_image()
md=Cs(CS_ARCH_X86,CS_MODE_64)
base=pe.OPTIONAL_HEADER.ImageBase
start=int(sys.argv[2],16)-base
for ins in md.disasm(data[start-64:start+32], base+start-64):
    mark=" <<<" if ins.address==int(sys.argv[2],16) else ""
    print(f"{ins.address:#x} {ins.bytes.hex():<24} {ins.mnemonic} {ins.op_str}{mark}")
