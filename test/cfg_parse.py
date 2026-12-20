import json
d = json.load(open(r"C:\neverlose\configs\hvh.one", encoding="utf-8"))
print("binds with field:")
for i in range(56):
    f = d.get("binds.%d.field" % i)
    if f:
        print(" ", i, f, "key", d.get("binds.%d.key" % i), "mode", d.get("binds.%d.key_mode" % i), "label", d.get("binds.%d.label" % i))
print("hitboxes", d["ragebot.hitboxes"], d["ragebot.selection.global.hitboxes"])
print("legit hitboxes", d["legitbot.global.aimbot.hitboxes"])
print("third disablers", d["visuals_world.view.third_person_disablers"], d["visuals_world.view.disable_overhead"], d["visuals_world.view.unlock_spectating"])
