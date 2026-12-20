import struct,sys
data=open(sys.argv[1],"rb").read()
def u16(b,o): return struct.unpack_from("<H",b,o)[0]
def u32(b,o): return struct.unpack_from("<I",b,o)[0]
e=u32(data,0x3c); nsec=u16(data,e+6); opt=e+24
print("e_lfanew",hex(e),"nsec",nsec,"opt",hex(opt),"magic",hex(u16(data,opt)))
sec=e+u16(data,e+20)
secs=[]
for i in range(nsec):
    o=sec+i*40
    vsize,vaddr,rsize,raddr=u32(data,o+8),u32(data,o+12),u32(data,o+16),u32(data,o+20)
    secs.append((data[o:o+8].rstrip(b"\0").decode("latin-1"),vaddr,vsize,raddr,rsize))
    print(" sec",secs[-1])
dd=opt+112+9*8
print("tls dir entry",hex(u32(data,dd)),hex(u32(data,dd+4)))
