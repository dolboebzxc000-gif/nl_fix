from PIL import Image
im = Image.open(r"nl_fix\test\shot.png")
crop = im.crop((500, 315, 1300, 385)).resize((2400, 210), Image.LANCZOS)
crop.save(r"nl_fix\test\topbar.png")
print("ok", crop.size)
