import struct, sys
def u16(b,o): return struct.unpack_from("<H",b,o)[0]
def u32(b,o): return struct.unpack_from("<I",b,o)[0]
def u64(b,o): return struct.unpack_from("<Q",b,o)[0]

dump_path = sys.argv[1]
img_base  = int(sys.argv[2],16)
img_size  = int(sys.argv[3],16)
data = open(dump_path,"rb").read()
assert data[:4]==b"MDMP"
streams=u32(data,8); dir_rva=u32(data,12)
tables={}
for i in range(streams):
    o=dir_rva+i*12; tables[u32(data,o)]=(u32(data,o+4),u32(data,o+8))

mods=[]; sz,r=tables[4]; n=u32(data,r); o=r+4
for i in range(n):
    base=u64(data,o); size=u32(data,o+8); namerva=u32(data,o+20); o+=108
    ln=u32(data,namerva); nm=data[namerva+4:namerva+4+ln].decode("utf-16-le","replace")
    mods.append((base,size,nm))
mods.sort()

mem=[]
if 9 in tables:
    sz,r=tables[9]; cnt=u64(data,r); cur=u64(data,r+8); o=r+16
    for i in range(cnt):
        st=u64(data,o); sz2=u64(data,o+8); o+=16
        mem.append((st,sz2,cur)); cur+=sz2
elif 5 in tables:
    sz,r=tables[5]; cnt=u32(data,r); o=r+4
    for i in range(cnt):
        st=u64(data,o); sz2=u32(data,o+8); rr=u32(data,o+12); o+=16
        mem.append((st,sz2,rr))
mem.sort()

def read_mem(addr, n):
    for st,sz2,rr in mem:
        if st <= addr < st+sz2:
            take=min(n, st+sz2-addr)
            return data[rr+(addr-st): rr+(addr-st)+take]
    return None

def where(addr):
    if img_base <= addr < img_base+img_size:
        return f"NL+{addr-img_base:#x}"
    for b,s,nm in mods:
        if b <= addr < b+s:
            short = nm.rsplit("\\",1)[-1]
            return f"{short}+{addr-b:#x}"
    return None

# exception stream
ex_rva = tables[6][1]
ex_tid = u32(data, ex_rva)
exc_code = u32(data, ex_rva+8)
exc_addr = u64(data, ex_rva+24)
npar = u32(data, ex_rva+32)
params = [u64(data, ex_rva+40+8*k) for k in range(min(npar,15))]
print(f"fault thread {ex_tid}  code {exc_code:#010x}  addr {where(exc_addr) or hex(exc_addr)}")
if params: print(f"  param0 {params[0]} (0=read,1=write)  param1 {params[1]:#018x}  -> {where(params[1]) or 'not in module list'}")

sz,r=tables[3]; tcount=u32(data,r); o=r+4
threads=[]
for i in range(tcount):
    tid=u32(data,o); ss=u64(data,o+16); ssz=u32(data,o+24); cs=u32(data,o+40); cr=u32(data,o+44)
    threads.append((tid,ss,ssz,cr)); o+=48

for tid,ss,ssz,cr in threads:
    ctx = data[cr:cr+0x200]
    if len(ctx) < 0x100: continue
    rip=u64(ctx,0xf8); rsp=u64(ctx,0x98); rbp=u64(ctx,0xa0)
    if tid != ex_tid:
        continue
    print(f"\nthread {tid}: rip {where(rip) or hex(rip)}  rsp {rsp:#x}  rbp {rbp:#x}")
    raw = read_mem(rsp, 0x400)
    if not raw:
        print("  stack not in dump"); continue
    near=[]
    for i in range(0, len(raw)-8, 8):
        val=u64(raw,i)
        w=where(val)
        if w and ("NL+" in w or "cs2" in w.lower() or "client.dll" in w.lower() or "tier0" in w.lower() or "engine" in w.lower() or "inputs" in w.lower() or "materialsystem" in w.lower()):
            near.append((rsp+i, val, w))
    for addr,val,w in near[:40]:
        print(f"  [{addr:#x}] {val:#018x}  {w}")

print("\n=== NL image frames anywhere in dump memory:")
hits={}
for st,sz2,rr in mem:
    chunk = data[rr:rr+sz2]
    pat = struct.pack("<Q", img_base)
    # look for any qword whose top bytes equal image base window
    for off in range(0, len(chunk)-8):
        v=struct.unpack_from("<Q",chunk,off)[0]
        if img_base <= v < img_base+img_size:
            hits[v-img_base]=hits.get(v-img_base,0)+1
for rva,cnt in sorted(hits.items())[:40]:
    print(f"  NL+{rva:#x} x{cnt}")
