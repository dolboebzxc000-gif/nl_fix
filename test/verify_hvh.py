import json, hashlib
a = json.load(open(r"C:\neverlose\configs\default.one", encoding="utf-8"))
b = json.load(open(r"C:\neverlose\configs\hvh.one", encoding="utf-8"))
print("keys equal:", set(a) == set(b), len(a), len(b))
raw = open(r"C:\neverlose\configs\hvh.one", "rb").read()
print("size", len(raw), "sha256", hashlib.sha256(raw).hexdigest()[:16])
print("head", raw[:40])
print("tail", raw[-30:])
