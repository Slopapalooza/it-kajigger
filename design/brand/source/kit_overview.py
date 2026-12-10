"""Draws board/kit-overview.png: the whole brand kit on one page.

Usage:
    python kit_overview.py RENDER   RENDER is the path to render_png.py (the tool build.py --tools uses)

The page is assembled from the files build.py writes, so run build.py --tools first.
"""
import base64, html, os, re, subprocess, sys

R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RENDER = sys.argv[1]
UI = "'Segoe UI Variable Text','Segoe UI',sans-serif"
UID = "'Segoe UI Variable Display','Segoe UI',sans-serif"

def uri(rel):
    with open(os.path.join(R, rel), "rb") as f:
        data = f.read()
    mime = "image/png" if rel.endswith(".png") else "image/svg+xml"
    return f"data:{mime};base64," + base64.b64encode(data).decode()

def size(rel):
    with open(os.path.join(R, rel), encoding="utf-8") as f:
        m = re.search(r'viewBox="0 0 ([\d.]+) ([\d.]+)"', f.read())
    return float(m.group(1)), float(m.group(2))

def img(rel, x, y, w=None, h=None, pix=False):
    if not rel.endswith(".png"):
        vw, vh = size(rel)
        if w is None: w = h * vw / vh
        if h is None: h = w * vh / vw
    style = ' style="image-rendering:pixelated"' if pix else ""
    return f'<image x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" href="{uri(rel)}"{style}/>'

def text(x, y, s, sz=16, wt=400, fill="#1B2130", fam=UI, anchor="start", extra=""):
    return f'<text x="{x}" y="{y}" font-family="{fam}" font-size="{sz}" font-weight="{wt}" fill="{fill}" text-anchor="{anchor}" {extra}>{html.escape(s)}</text>'

def label(x, y, s):
    return text(x, y, s, 13, 700, "#8792AA", extra='letter-spacing="2"')

W, H = 1600, 1250
s = f'<rect width="{W}" height="{H}" fill="#EEF0F4"/>'
s += text(40, 62, "IT-Kajigger brand kit", 34, 700, "#1B2130", UID)
s += text(40, 92, "Gizmo with Lights: what it wears says which product; the color of what it wears is the status light.", 17, 400, "#5F6B85")
# row 1
s += '<rect x="40" y="120" width="960" height="300" rx="20" fill="#FFFFFF"/>' + label(64, 154, "PRIMARY LOGO")
s += img("logo/it-kajigger-horizontal.svg", 90, 185, w=860)
s += '<rect x="1020" y="120" width="540" height="300" rx="20" fill="#1B1640"/>' + text(1044, 154, "STACKED, ON DARK", 13, 700, "#8C86B8", extra='letter-spacing="2"')
s += img("logo/it-kajigger-stacked-on-dark.svg", 1085, 176, w=410)
# row 2
s += '<rect x="40" y="440" width="640" height="230" rx="20" fill="#FFFFFF"/>' + label(64, 474, "SYMBOL")
chips = [("logo/itkj-symbol.svg", "#F3F4F7", "color"), ("logo/itkj-symbol.svg", "#1B1640", "on dark"),
         ("logo/itkj-symbol-black.svg", "#FFFFFF", "black"), ("logo/itkj-symbol-white.svg", "#111111", "white")]
for i, (f, bg, lab) in enumerate(chips):
    x = 64 + i * 150
    stroke = ' stroke="#D3D8E3"' if bg == "#FFFFFF" else ""
    s += f'<rect x="{x}" y="492" width="134" height="134" rx="14" fill="{bg}"{stroke}/>' + img(f, x + 19, 511, w=96)
    s += text(x + 67, 650, lab, 13, 400, "#5F6B85", anchor="middle")
s += '<rect x="700" y="440" width="860" height="230" rx="20" fill="#FFFFFF"/>' + label(724, 474, "ON DARK, AND ONE COLOR")
s += '<rect x="724" y="492" width="400" height="134" rx="14" fill="#1B1640"/>' + img("logo/it-kajigger-horizontal-on-dark.svg", 754, 525, w=340)
s += '<rect x="1136" y="492" width="400" height="134" rx="14" fill="#FFFFFF" stroke="#D3D8E3"/>' + img("logo/it-kajigger-horizontal-black.svg", 1166, 525, w=340)
s += text(924, 650, "it-kajigger-horizontal-on-dark", 13, 400, "#5F6B85", anchor="middle")
s += text(1336, 650, "it-kajigger-horizontal-black", 13, 400, "#5F6B85", anchor="middle")
# row 3 products
s += '<rect x="40" y="690" width="1520" height="250" rx="20" fill="#FFFFFF"/>' + label(64, 724, "PRODUCTS")
for i, (key, name) in enumerate((("agent", "ITKJ Endpoint Agent"), ("remote", "ITKJ Remote"), ("jit", "ITKJ JIT Admin"))):
    x = 64 + i * 500
    s += img(f"products/itkj-{key}.svg", x, 744, w=120)
    s += text(x + 140, 778, name, 20, 600, "#1B2130")
    s += img(f"products/itkj-{key}-lockup.svg", x + 138, 800, h=33)
    for j, bg in enumerate(("#E7ECF3", "#1C1F26")):
        bx = x + 140 + j * 122
        s += f'<rect x="{bx}" y="852" width="110" height="60" rx="10" fill="{bg}"/>'
        s += img(f"icons/png/itkj-{key}-16.png", bx + 12, 864, 16, 16) + img(f"icons/png/itkj-{key}-24.png", bx + 36, 860, 24, 24)
        s += img(f"icons/png/itkj-{key}-32.png", bx + 68, 856, 32, 32)
        s += text(bx + 55, 904, "16 / 24 / 32 px", 10, 400, "#5F6B85" if j == 0 else "#B0B9CB", anchor="middle")
# row 4 states + color
s += '<rect x="40" y="960" width="700" height="250" rx="20" fill="#FFFFFF"/>' + label(64, 994, "AGENT TRAY STATES")
for i, (key, lab) in enumerate((("agent", "healthy"), ("agent-attention", "attention"), ("agent-alert", "alert"), ("agent-offline", "offline"))):
    x = 64 + i * 166
    src = "products/itkj-agent.svg" if key == "agent" else f"products/states/itkj-{key}.svg"
    s += f'<rect x="{x}" y="1012" width="150" height="120" rx="14" fill="#F3F4F7"/>' + img(src, x + 31, 1028, w=88)
    s += text(x + 75, 1156, lab, 15, 600, "#1B2130", anchor="middle")
    s += f'<rect x="{x + 21}" y="1166" width="50" height="30" rx="6" fill="#E7ECF3"/>' + img(f"icons/png/itkj-{key}-16.png", x + 38, 1173, 16, 16)
    s += f'<rect x="{x + 79}" y="1166" width="50" height="30" rx="6" fill="#1C1F26"/>' + img(f"icons/png/itkj-{key}-16.png", x + 96, 1173, 16, 16)
s += '<rect x="760" y="960" width="800" height="250" rx="20" fill="#FFFFFF"/>' + label(784, 994, "COLOR")
cols = [("Violet", "#6B4EFF", "brand"), ("Night", "#1B1640", "text, dark"), ("Green", "#2FD27A", "healthy"), ("Sky", "#5CC8FF", "in session"),
        ("Amber", "#FFC83D", "attention"), ("Red", "#FF5A5A", "alert only"), ("Gray", "#8792AA", "offline")]
for i, (nm, hx, role) in enumerate(cols):
    x = 784 + i * 108
    s += f'<rect x="{x}" y="1012" width="94" height="94" rx="14" fill="{hx}"/>'
    s += text(x + 2, 1132, nm, 15, 700, "#1B2130") + text(x + 2, 1152, hx, 13, 400, "#5F6B85", "Consolas,monospace") + text(x + 2, 1172, role, 12, 400, "#8792AA")
out = os.path.join(R, "board", "kit-overview.svg")
with open(out, "w", encoding="utf-8") as f:
    f.write(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}"><title>IT-Kajigger brand kit</title>{s}</svg>')
subprocess.run([sys.executable, RENDER, out, "-o", out[:-4] + ".png", "--width", str(W), "--height", str(H), "--bg", "#EEF0F4"], check=True, capture_output=True)
os.remove(out)
print("ok")
