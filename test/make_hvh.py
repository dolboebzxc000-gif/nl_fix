import json, copy
src = r"C:\neverlose\configs\default.one"
d = json.load(open(src, encoding="utf-8"))
orig = copy.deepcopy(d)

d["menu_key"] = 45
d["presets_auto_save"] = True

# --- ESP enemy ---
d["targets.enemy.esp.enabled"] = True
for it in ("bounding_box", "skeleton", "health_bar", "name", "icon", "distance", "bomb_flag", "defuser_flag"):
    k = "targets.enemy.esp.item.%s.enabled" % it
    if k in d:
        d[k] = True
# --- world esp ---
d["visuals_world.esp.bomb.enabled"] = True
d["visuals_world.esp.grenades.enabled"] = True
# --- ragebot ---
d["ragebot.enabled"] = True
d["ragebot.silent"] = True
d["ragebot.remove_spread"] = True
d["ragebot.hitchance"] = 60
d["ragebot.min_damage"] = 30
d["ragebot.extrapolation"] = True
d["ragebot.auto_stop"] = True
d["ragebot.double_tap"] = True
d["ragebot.auto_scope"] = True
d["ragebot.history"] = 2
d["ragebot.selection.global.hitchance"] = 65
d["ragebot.selection.global.min_damage"] = 25
# --- antiaim ---
d["antiaim.enabled"] = True
d["antiaim.hide_shots"] = True
# --- removals / qol ---
d["removals.flash"] = True
d["hitmarker.enabled"] = True
d["indicators.enabled"] = True
d["features.hit_sound"] = True

changed = {k: (orig[k], d[k]) for k in d if orig.get(k) != d[k]}
out = r"C:\neverlose\configs\hvh.one"
with open(out, "w", encoding="utf-8", newline="\n") as f:
    json.dump(d, f, indent=2, ensure_ascii=False)
    f.write("\n")
print("written", out, "keys", len(d), "changed", len(changed))
for k, (a, b) in changed.items():
    print("  %s: %r -> %r" % (k, a, b))
