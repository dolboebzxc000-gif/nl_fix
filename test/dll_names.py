import os
data = open(os.path.join(os.environ["USERPROFILE"], r"Downloads\_nl_crack_tg\neverlose by @televensi.dll"), "rb").read()
for n in (b"emotion", b"backwards", b"spin", b"static", b"off\x00", b"down\x00", b"up\x00", b"left\x00", b"right\x00"):
    hits=[]; s=0
    while True:
        i=data.find(n,s)
        if i<0: break
        hits.append(i); s=i+1
    print(n, len(hits), hits[:8])
def strs(lo, hi, minlen=2):
    out=[]; i=lo
    while i < hi:
        if 32 <= data[i] < 127:
            j=i
            while j < hi and 32 <= data[j] < 127: j+=1
            if j-i >= minlen: out.append((i, data[i:j].decode()))
            i=j
        else: i+=1
    return out
print(strs(7282500, 7283600))
