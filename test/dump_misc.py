import struct,sys
def u32(b,o): return struct.unpack_from("<I",b,o)[0]
d=open(sys.argv[1],"rb").read()
dir_rva=u32(d,12); n=u32(d,8); T={}
for i in range(n):
    o=dir_rva+i*12; T[u32(d,o)]=(u32(d,o+4),u32(d,o+8))
print("streams:",sorted(T))
if 15 in T:
    sz,r=T[15]
    print("misc size",u32(d,r),"pid",u32(d,r+8),"exe time",u32(d,r+20 & 0xffffffff), "flags", u32(d, r+4))
