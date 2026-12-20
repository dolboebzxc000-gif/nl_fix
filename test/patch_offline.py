import sys
sys.path.insert(0,"nl_fix")
import nl_map, tls_lazy, struct
li = nl_map.LocalImage(r"nl_fix\test\mapme.dll")
tls = li.tls()
print("tls", tls)
raw = open(r"nl_fix\test\mapme.dll","rb").read()
for reg, pat in tls_lazy.TLS_GS_PATTERNS.items():
    n=0; s=0
    while True:
        i=raw.find(pat,s)
        if i<0: break
        n+=1; s=i+1
    if n: print(reg, n)
base=0x180000000
image=bytearray(li.pe.get_memory_mapped_image() if hasattr(li.pe,'get_memory_mapped_image') else raw)
getters={r: base+0x1000000+0x40*i for i,r in enumerate(["rax","rcx","rdx","rbx","rbp","rsi","rdi"])}
print("used", tls_lazy.used_tls_regs(bytes(image), li.pe))
n = tls_lazy.patch_tls_accessors(image, li.pe, base, getters)
print("patched", n)
print("at 0x1767:", image[0x1767:0x1775].hex())
print("at 0x15af:", image[0x15af:0x15bd].hex())
