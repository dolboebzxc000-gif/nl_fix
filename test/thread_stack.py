import struct,sys
def u32(b,o): return struct.unpack_from("<I",b,o)[0]
def u64(b,o): return struct.unpack_from("<Q",b,o)[0]
d=open(sys.argv[1],"rb").read(); img=int(sys.argv[2],16); isz=int(sys.argv[3],16)
dd=u32(d,12); n=u32(d,8); T={}
for i in range(n):
    o=dd+i*12; T[u32(d,o)]=(u32(d,o+4),u32(d,o+8))
sz,r=T[3]; tc=u32(d,r); o=r+4; th=[]
for i in range(tc):
    th.append((u32(d,o),u64(d,o+16),u32(d,o+24),u32(d,o+44))); o+=48
mods=[]
sz,r=T[4]; cnt=u32(d,r); o=r+4
for i in range(cnt):
    b=u64(d,o); s=u32(d,o+8); nr=u32(d,o+20); o+=108
    ln=u32(d,nr); nm=d[nr+4:nr+4+ln].decode("utf-16-le","replace"); mods.append((b,s,nm))
mem=[]
if 9 in T:
    sz2,r2=T[9]; c2=u64(d,r2); cur=u64(d,r2+8); oo=r2+16
    for i in range(c2):
        st=u64(d,oo); ss=u64(d,oo+8); oo+=16; mem.append((st,ss,cur)); cur+=ss
elif 5 in T:
    sz2,r2=T[5]; c2=u32(d,r2); oo=r2+4
    for i in range(c2):
        st=u64(d,oo); ss=u32(d,oo+8); rr=u32(d,oo+12); oo+=16; mem.append((st,ss,rr))
def where(a):
    if img<=a<img+isz: return f"NL+{a-img:#x}"
    for b,s,nm in mods:
        if b<=a<b+s: return nm.rsplit("\\",1)[-1]+f"+{a-b:#x}"
    return None
tid=int(sys.argv[4])
for t,ss,ssz,cr in th:
    if t!=tid: continue
    ctx=d[cr:cr+0x200]; rsp=u64(ctx,0x98); rbp=u64(ctx,0xa0)
    print(f"thread {t} rsp {rsp:#x} rbp {rbp:#x}")
    raw=None
    for st,szz,rr in mem:
        if st<=rsp<st+szz: raw=d[rr+(rsp-st): rr+szz]; break
    if not raw: print(" no stack"); break
    for i in range(0, min(len(raw),0x2000)-8, 8):
        v=u64(raw,i)
        w=where(v)
        if w and ("NL+" in w or "cs2" in w.lower() or "tier0" in w.lower() or "engine2" in w.lower() or "client" in w.lower() or "ntdll" in w.lower() or "kernel32" in w.lower() or "KERNELBASE" in w.upper()):
            print(f"  [{rsp+i:#x}] {v:#018x} {w}")
