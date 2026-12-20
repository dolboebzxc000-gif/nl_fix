import json, copy
d = json.load(open(r"C:\neverlose\configs\hvh.one", encoding="utf-8"))
orig = copy.deepcopy(d)

# --- третье лицо ---
d["third_person.enabled"] = True
d["third_person.distance"] = 110
d["visuals_world.view.force_third_person"] = True
d["visuals_world.view.third_person_distance"] = 110
d["visuals_world.view.third_person_disablers"] = [False, False]

# --- рагебот ---
d["ragebot.enabled"] = True
d["ragebot.silent"] = True
d["ragebot.remove_spread"] = True
d["ragebot.hitchance"] = 65
d["ragebot.min_damage"] = 100
d["ragebot.lethal"] = True
d["ragebot.force_shot"] = False
d["ragebot.auto_stop"] = True
d["ragebot.stop_between_shots"] = False
d["ragebot.stop_early"] = True
d["ragebot.extrapolation"] = True
d["ragebot.double_tap"] = True
d["ragebot.auto_scope"] = True
d["ragebot.delay_shot"] = [False, False]
d["ragebot.history"] = 2
d["ragebot.hitboxes"] = [True, True, True, False, False, False]
d["ragebot.selection.global.hitboxes"] = [True, True, True, False, False, False]
d["ragebot.selection.global.hitchance"] = 65
d["ragebot.selection.global.min_hitchance"] = 25
d["ragebot.selection.global.min_damage"] = 100

# --- анти-аим ---
d["antiaim.enabled"] = True
d["antiaim.hide_shots"] = True
d["antiaim.jitter"] = True
d["antiaim.jitter_range"] = 25
d["antiaim.spin"] = False

changed = {k: (orig.get(k), d[k]) for k in d if orig.get(k) != d[k]}
out = r"C:\neverlose\configs\hvh2.one"
with open(out, "w", encoding="utf-8", newline="\n") as f:
    json.dump(d, f, indent=2, ensure_ascii=False)
    f.write("\n")
print("written", out, "keys", len(d), "changed", len(changed))
for k, (a, b) in changed.items():
    print("  %s: %r -> %r" % (k, a, b))
