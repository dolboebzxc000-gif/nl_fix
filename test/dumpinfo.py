import struct, sys, datetime

def u8(b, o): return b[o]
def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]
def u64(b, o): return struct.unpack_from("<Q", b, o)[0]

path = sys.argv[1]
data = open(path, "rb").read()
assert data[:4] == b"MDMP", data[:4]
streams = u32(data, 8); dir_rva = u32(data, 12)
ts = u32(data, 20)
print(f"dump  : {path}")
print(f"size  : {len(data)} B, streams {streams}, ts {datetime.datetime.utcfromtimestamp(ts)} UTC")
print(f"flags : {u64(data, 24):#x}")

tables = {}
for i in range(streams):
    o = dir_rva + i * 12
    t, sz, rva = u32(data, o), u32(data, o + 4), u32(data, o + 8)
    tables[t] = (sz, rva)

if 7 in tables:
    sz, rva = tables[7]
    print(f"sysinfo: arch {u16(data, rva):#x} level {u16(data, rva+2):#x} rev {u16(data, rva+4):#x} cpus {u8(data, rva+6)} product {u8(data, rva+8)}")

mods = []
if 4 in tables:
    sz, rva = tables[4]
    n = u32(data, rva)
    o = rva + 4
    for i in range(n):
        base = u64(data, o); size = u32(data, o + 8); namerva = u32(data, o + 20)
        o += 108
        ln = u32(data, namerva)
        name = data[namerva + 4: namerva + 4 + ln].decode("utf-16-le", "replace")
        mods.append((base, size, name))
    print(f"modules: {n}")

if 6 in tables:
    sz, rva = tables[6]
    tid = u32(data, rva)
    e = rva + 8
    code = u32(data, e); flags = u32(data, e + 4); addr = u64(data, e + 16)
    npar = u32(data, e + 24)
    params = [u64(data, e + 32 + 8 * k) for k in range(min(npar, 15))]
    print(f"exception: thread {tid} code {code:#010x} flags {flags:#x} address {addr:#018x} params {npar}")
    print("  params: " + " ".join(f"{p:#018x}" for p in params))
    for base, size, name in mods:
        if base <= addr < base + size:
            print(f"  fault inside: {name} + {addr - base:#x}")
            break
    else:
        print("  fault module: NOT IN MODULE LIST (manual-mapped / JIT region)")

if 3 in tables:
    sz, rva = tables[3]
    print(f"threads: {u32(data, rva)}")

for base, size, name in mods:
    low = name.lower()
    if low.endswith("cs2.exe") or "tier0" in low or "client.dll" in low or "neverlose" in low:
        print(f"  {name}  base {base:#018x} size {size:#x}")
