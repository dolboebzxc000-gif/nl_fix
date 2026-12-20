import struct,sys
def u32(b,o): return struct.unpack_from("<I",b,o)[0]
def u64(b,o): return struct.unpack_from("<Q",b,o)[0]
d=open(sys.argv[1],"rb").read()
streams=u32(d,8); dir_rva=u32(d,12); T={}
for i in range(streams):
    o=dir_rva+i*12; T[u32(d,o)]=(u32(d,o+4),u32(d,o+8))
sz,r=T[4]; n=u32(d,r); o=r+4; mods=[]
for i in range(n):
    base=u64(d,o); size=u32(d,o+8); nr=u32(d,o+20); o+=108
    ln=u32(d,nr); nm=d[nr+4:nr+4+ln].decode("utf-16-le","replace"); mods.append((base,size,nm))
img=0x18939000000
hit=[m for m in mods if img-0x1000 <= m[0] < img+0x2000000]
print("modules:",len(mods),"ours in module list:",[(hex(a),hex(b),c) for a,b,c in hit])
print("first modules:", [c.rsplit("\\",1)[-1] for a,b,c in mods[:6]])
# any qword in dump memory referencing our image?
mem=[]
if 9 in T:
    sz2,r2=T[9]; cnt=u64(d,r2); cur=u64(d,r2+8); oo=r2+16
    for i in range(cnt):
        st=u64(d,oo); ss=u64(d,oo+8); oo+=16; mem.append((st,ss,cur)); cur+=ss
elif 5 in T:
    sz2,r2=T[5]; cnt=u32(d,r2); oo=r2+4
    for i in range(cnt):
        st=u64(d,oo); ss=u32(d,oo+8); rr=u32(d,oo+12); oo+=16; mem.append((st,ss,rr))
print("mem ranges:",len(mem))
pat=struct.pack("<Q",img)
cnt=sum(chunk.count(pat) for st,ss,rr in mem for chunk in [d[rr:rr+ss]])
print("qword refs to our base:",cnt)
sz2,r3=T[3]; tc=u32(d,r3); print("threads:",tc)
oo=r3+4
for i in range(tc):
    tid=u32(d,oo); cs=u32(d,oo+40); cr=u32(d,oo+44); oo+=48
    if cs:
        ctx=d[cr:cr+0x200]; rip=u64(ctx,0xf8)
        for a,b,c in mods:
            if a<=rip<a+b:
                nm=c.rsplit("\\",1)[-1]; print(f"  t{tid} rip {nm}+{rip-a:#x}"); break
