import json
j = json.load(open(r"nl_fix\configs\legit.cfg", encoding="utf-8-sig"))
e = j["esp"]
print("esp keys:", list(e))
for k, v in e.items():
    if isinstance(v, dict):
        print(" ", k, {kk: v[kk] for kk in list(v)[:6]})
    else:
        print(" ", k, v)
m = j["misc"]
print("misc:", {k: m[k] for k in list(m)[:20] if isinstance(m[k], (bool, int, float))})
