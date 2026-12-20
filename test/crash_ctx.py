import struct, sys, subprocess
try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
except ImportError:
    Cs = None

def u16(b,o): return struct.unpack_from("<H",b,o)[0]
def u32(b,o): return struct.unpack_from("<I",b,o)[0]
def u64(b,o): return struct.unpack_from("<Q",b,o)[0]

dll_path, dump_path, rva = sys.argv[1], sys.argv[2], int(sys.argv[3], 16)
pe = open(dll_path,"rb").read()
data = open(dump_path,"rb").read()

# --- PE: rva -> file offset
e_lfanew = u32(pe,0x3c); nsec = u16(pe,e_lfanew+6); opt = e_lfanew+24
sec = opt + u16(pe,e_lfanew+20)
sections=[]
for i in range(nsec):
    o = sec + i*40
    name = pe[o:o+8].rstrip(b"\0").decode("latin-1")
    vsize, vaddr, rsize, raddr = u32(pe,o+8), u32(pe,o+12), u32(pe,o+16), u32(pe,o+20)
    sections.append((name,vaddr,vsize,raddr,rsize))
def rva2off(r):
    for name,vaddr,vsize,raddr,rsize in sections:
        if vaddr <= r < vaddr + max(vsize,rsize):
            return raddr + (r - vaddr), name, r - vaddr
    return None,None,None
off,name,delta = rva2off(rva)
print(f"crash RVA {rva:#x} -> section {name} + {delta:#x}, file offset {off:#x}")
if off:
    code = pe[off-48:off+64]
    if Cs:
        md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail = False
        base = rva-48
        for ins in md.disasm(code, base):
            mark = "  <== FAULT" if ins.address == rva else ""
            print(f"  {ins.address:#08x}  {ins.bytes.hex():<16} {ins.mnemonic} {ins.op_str}{mark}")
    else:
        print("  capstone missing, raw: " + code.hex())

# --- dump streams
assert data[:4]==b"MDMP"
streams=u32(data,8); dir_rva=u32(data,12)
tables={}
for i in range(streams):
    o=dir_rva+i*12; tables[u32(data,o)]=(u32(data,o+4),u32(data,o+8))

mods=[]; sz,rva_m=tables[4]; n=u32(data,rva_m); o=rva_m+4
for i in range(n):
    base=u64(data,o); size=u32(data,o+8); namerva=u32(data,o+20); o+=108
    ln=u32(data,namerva); name2=data[namerva+4:namerva+4+ln].decode("utf-16-le","replace")
    mods.append((base,size,name2))

# memory map from Memory64List (9) or MemoryList (5)
mem=[]
if 9 in tables:
    sz,r= tables[9]; cnt=u64(data,r); base_rva=u64(data,r+8); o=r+16
    cur=base_rva
    for i in range(cnt):
        start=u64(data,o); size=u64(data,o+8); o+=16
        mem.append((start,size,cur)); cur+=size
elif 5 in tables:
    sz,r=tables[5]; cnt=u32(data,r); o=r+4
    for i in range(cnt):
        start=u64(data,o); size=u32(data,o+8); rr=u32(data,o+12); o+=16
        mem.append((start,size,rr))

def read_mem(addr, n):
    for start,size,rr in mem:
        if start <= addr < start+size:
            take=min(n, start+size-addr)
            return data[rr + (addr-start): rr + (addr-start) + take]
    return None

# thread contexts
sz,r=tables[3]; tcount=u32(data,r); o=r+4
ctxs=[]
for i in range(tcount):
    tid=u32(data,o); stack_start=u64(data,o+16); stack_size=u32(data,o+24)
    ctx_size=u32(data,o+40); ctx_rva=u32(data,o+44)
    ctxs.append((tid,stack_start,stack_size,ctx_size,ctx_rva))
    o+=48

target_rsp = None
for tid,ss,ssize,cs,cr in ctxs:
    raw = read_mem(ss, min(ssize,0x1000)) or b""
    if cr in (0,) : continue
    ctx = data[cr:cr+0x200]
    if len(ctx) < 0x100: continue
    rsp=u64(ctx,0x98); rip=u64(ctx,0xf8)
    print(f"thread {tid}: rip {rip:#018x} rsp {rsp:#018x}")
    if rid := None: pass
print(f"threads in dump: {tcount}, memory ranges: {len(mem)}")
