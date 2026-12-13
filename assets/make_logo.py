"""Draws assets/logo.png (200 px) and assets/logo-512.png. Needs Pillow: pip install pillow."""
import os
from PIL import Image, ImageDraw, ImageFilter, ImageChops
S = 1600                      # supersampled canvas, downsampled at the end
C1, C2 = (200, 30, 45), (110, 12, 24)   # split background: red / deep oak red
W = 112                       # stroke width
GAP = 34                      # weave gap

def mask():
    return Image.new("L", (S, S), 0)

# --- split-colour circle (transparent outside) ---
bg = Image.new("RGBA", (S, S), (0, 0, 0, 0))
half = Image.new("RGBA", (S, S), C2 + (255,))
d = ImageDraw.Draw(half)
d.polygon([(0, 0), (S, 0), (0, S)], fill=C1 + (255,))   # diagonal split
circle = mask(); ImageDraw.Draw(circle).ellipse((8, 8, S - 8, S - 8), fill=255)
bg.paste(half, (0, 0), circle)

# --- letters, kept inside the central ~60% (20% margin each side) ---
cx, cy, R = 800, 860, 380
G = mask(); g = ImageDraw.Draw(G)
g.ellipse((cx - R, cy - R, cx + R, cy + R), fill=255)
g.ellipse((cx - R + W, cy - R + W, cx + R - W, cy + R - W), fill=0)
g.pieslice((cx - R - 10, cy - R - 10, cx + R + 10, cy + R + 10), -62, 0, fill=0)  # mouth of the G
g.rectangle((cx + 40, cy - W // 2, cx + R, cy + W // 2), fill=255)               # G crossbar
g.rectangle((cx + R - W, cy - W // 2, cx + R, cy + R * 0.55), fill=255)            # G spur

T = mask(); t = ImageDraw.Draw(T)
top = 400
t.rectangle((cx - 330, top, cx + 330, top + W), fill=255)          # T bar
t.rectangle((cx - W // 2, top, cx + W // 2, cy + R + 60), fill=255)  # T stem

def dil(m, px):
    return m.filter(ImageFilter.MaxFilter(px * 2 + 1)) if px < 40 else m.resize((S // 4, S // 4)).filter(ImageFilter.MaxFilter((px // 4) * 2 + 1)).resize((S, S))

def region(y0, y1):
    m = mask(); ImageDraw.Draw(m).rectangle((0, y0, S, y1), fill=255); return m

# weave: G over the T bar at the top, T stem over the G at the bottom, stem over crossbar
top_r = region(0, cy - R + W + 40)
low_r = region(cy - R + W + 40, S)
T_cut = ImageChops.subtract(T, ImageChops.multiply(dil(G, GAP), top_r))
G_cut = ImageChops.subtract(G, ImageChops.multiply(dil(T, GAP), low_r))
letters = ImageChops.lighter(T_cut, G_cut)

white = Image.new("RGBA", (S, S), (255, 255, 255, 255))
# soft shadow for depth
shadow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
shadow.paste(Image.new("RGBA", (S, S), (40, 0, 5, 110)), (14, 18), letters)
shadow = shadow.filter(ImageFilter.GaussianBlur(14))
out = Image.alpha_composite(bg, Image.composite(shadow, Image.new("RGBA", (S, S), (0,0,0,0)), circle))
out.paste(white, (0, 0), letters)

base = os.path.dirname(os.path.abspath(__file__)) + os.sep
out.resize((200, 200), Image.LANCZOS).save(base + "logo.png", optimize=True)
out.resize((512, 512), Image.LANCZOS).save(base + "logo-512.png", optimize=True)
print("saved")
