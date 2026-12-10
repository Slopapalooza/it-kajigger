"""Builds the IT-Kajigger brand kit ("Gizmo with Lights") as outlined, stroke-free SVG files.

Usage:
    python build.py                 write the SVG masters only
    python build.py --tools DIR     also render PNG and ICO files (DIR holds render_png.py and export_variants.py)

Everything is drawn from the numbers in this file; there is no other source artwork.
"""
import argparse
import html
import math
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

VIOLET, NIGHT, WHITE = "#6B4EFF", "#1B1640", "#FFFFFF"
GREEN, SKY, AMBER, RED = "#2FD27A", "#5CC8FF", "#FFC83D", "#FF5A5A"
GRAY, DIM = "#8792AA", "#5F6B85"


# ---------------------------------------------------------------- geometry helpers
def n(v):
    s = f"{v:.2f}".rstrip("0").rstrip(".")
    return "0" if s in ("-0", "") else s


class T:
    """Uniform scale plus translation, baked into coordinates so the files carry no transforms."""

    def __init__(self, s=1.0, tx=0.0, ty=0.0):
        self.s, self.tx, self.ty = s, tx, ty

    def pt(self, x, y):
        return self.s * x + self.tx, self.s * y + self.ty

    def then(self, other):
        return T(self.s * other.s, self.tx * other.s + other.tx, self.ty * other.s + other.ty)


I = T()


def P(t, x, y):
    px, py = t.pt(x, y)
    return f"{n(px)} {n(py)}"


def circle(cx, cy, r, t=I, ccw=False):
    x, y = t.pt(cx, cy)
    r *= t.s
    sw = 0 if ccw else 1
    return f"M{n(x - r)} {n(y)}A{n(r)} {n(r)} 0 1 {sw} {n(x + r)} {n(y)}A{n(r)} {n(r)} 0 1 {sw} {n(x - r)} {n(y)}Z"


def rect(x, y, w, h, t=I):
    return f"M{P(t, x, y)}L{P(t, x + w, y)}L{P(t, x + w, y + h)}L{P(t, x, y + h)}Z"


def rrect(x, y, w, h, r, t=I):
    a = n(r * t.s)
    return (f"M{P(t, x + r, y)}L{P(t, x + w - r, y)}A{a} {a} 0 0 1 {P(t, x + w, y + r)}L{P(t, x + w, y + h - r)}"
            f"A{a} {a} 0 0 1 {P(t, x + w - r, y + h)}L{P(t, x + r, y + h)}A{a} {a} 0 0 1 {P(t, x, y + h - r)}"
            f"L{P(t, x, y + r)}A{a} {a} 0 0 1 {P(t, x + r, y)}Z")


def pill(x, y, w, h, t=I, ccw=False):
    """A fully rounded bar, vertical or horizontal. Clockwise unless ccw (ccw makes it a hole)."""
    if h >= w:
        r = w / 2
        a = n(r * t.s)
        if ccw:
            return (f"M{P(t, x, y + r)}L{P(t, x, y + h - r)}A{a} {a} 0 0 0 {P(t, x + w, y + h - r)}"
                    f"L{P(t, x + w, y + r)}A{a} {a} 0 0 0 {P(t, x, y + r)}Z")
        return (f"M{P(t, x, y + r)}A{a} {a} 0 0 1 {P(t, x + w, y + r)}L{P(t, x + w, y + h - r)}"
                f"A{a} {a} 0 0 1 {P(t, x, y + h - r)}Z")
    r = h / 2
    a = n(r * t.s)
    if ccw:
        return (f"M{P(t, x + r, y)}A{a} {a} 0 0 0 {P(t, x + r, y + h)}L{P(t, x + w - r, y + h)}"
                f"A{a} {a} 0 0 0 {P(t, x + w - r, y)}Z")
    return (f"M{P(t, x + r, y)}L{P(t, x + w - r, y)}A{a} {a} 0 0 1 {P(t, x + w - r, y + h)}"
            f"L{P(t, x + r, y + h)}A{a} {a} 0 0 1 {P(t, x + r, y)}Z")


def squircle(x, y, w, h, c, t=I):
    """Rounded rectangle whose corners ease in (no abrupt straight-to-arc joint). c is the nominal corner radius."""
    a = min(1.28 * c, w / 2, h / 2)
    k = 0.72 * a
    x2, y2 = x + w, y + h
    return (f"M{P(t, x + a, y)}L{P(t, x2 - a, y)}C{P(t, x2 - a + k, y)} {P(t, x2, y + a - k)} {P(t, x2, y + a)}"
            f"L{P(t, x2, y2 - a)}C{P(t, x2, y2 - a + k)} {P(t, x2 - a + k, y2)} {P(t, x2 - a, y2)}"
            f"L{P(t, x + a, y2)}C{P(t, x + a - k, y2)} {P(t, x, y2 - a + k)} {P(t, x, y2 - a)}"
            f"L{P(t, x, y + a)}C{P(t, x, y + a - k)} {P(t, x + a - k, y)} {P(t, x + a, y)}Z")


def rotate(p, deg, about):
    a = math.radians(deg)
    dx, dy = p[0] - about[0], p[1] - about[1]
    return about[0] + dx * math.cos(a) - dy * math.sin(a), about[1] + dx * math.sin(a) + dy * math.cos(a)


def fillet(points, r, t=I):
    """Clockwise polygon with every corner rounded to radius r."""
    out = []
    cnt = len(points)
    for i in range(cnt):
        prev, cur, nxt = points[i - 1], points[i], points[(i + 1) % cnt]
        v1 = (prev[0] - cur[0], prev[1] - cur[1])
        v2 = (nxt[0] - cur[0], nxt[1] - cur[1])
        l1, l2 = math.hypot(*v1), math.hypot(*v2)
        u1, u2 = (v1[0] / l1, v1[1] / l1), (v2[0] / l2, v2[1] / l2)
        half = math.acos(max(-1, min(1, u1[0] * u2[0] + u1[1] * u2[1]))) / 2
        d = min(r / math.tan(half), 0.45 * l1, 0.45 * l2)
        rr = d * math.tan(half)
        a = (cur[0] + u1[0] * d, cur[1] + u1[1] * d)
        b = (cur[0] + u2[0] * d, cur[1] + u2[1] * d)
        cross = (cur[0] - prev[0]) * (nxt[1] - cur[1]) - (cur[1] - prev[1]) * (nxt[0] - cur[0])
        out.append(f"{'M' if i == 0 else 'L'}{P(t, *a)}A{n(rr * t.s)} {n(rr * t.s)} 0 0 {1 if cross > 0 else 0} {P(t, *b)}")
    return "".join(out) + "Z"


TOKENS = re.compile(r"[MVHLA]|-?\d*\.?\d+")


def segments(d):
    """Parses the small path dialect used below (M, V, H, L and circular A, absolute) into line and arc segments."""
    toks = TOKENS.findall(d)
    i, cur, out = 0, None, []
    while i < len(toks):
        c = toks[i]
        i += 1
        if c == "M":
            cur = (float(toks[i]), float(toks[i + 1]))
            i += 2
        elif c in "VHL":
            if c == "V":
                q = (cur[0], float(toks[i]))
                i += 1
            elif c == "H":
                q = (float(toks[i]), cur[1])
                i += 1
            else:
                q = (float(toks[i]), float(toks[i + 1]))
                i += 2
            out.append(("L", cur, q))
            cur = q
        elif c == "A":
            q = (float(toks[i + 5]), float(toks[i + 6]))
            out.append(("A", cur, q, float(toks[i]), int(toks[i + 3]), int(toks[i + 4])))
            cur = q
            i += 7
    return out


def stroke_outline(d, width, t=I, dx=0.0):
    """Expands a round-capped, round-joined stroke into closed clockwise outlines, one per segment.

    The outlines overlap; inside one nonzero-filled path they render as a single seamless shape.
    """
    r = width / 2
    a = n(r * t.s)
    out = []
    for seg in segments(d):
        p, q = (seg[1][0] + dx, seg[1][1]), (seg[2][0] + dx, seg[2][1])
        if seg[0] == "L":
            length = math.hypot(q[0] - p[0], q[1] - p[1])
            ux, uy = (q[0] - p[0]) / length, (q[1] - p[1]) / length
            nx, ny = uy * r, -ux * r  # left of travel
            out.append(f"M{P(t, p[0] + nx, p[1] + ny)}L{P(t, q[0] + nx, q[1] + ny)}A{a} {a} 0 0 1 {P(t, q[0] - nx, q[1] - ny)}"
                       f"L{P(t, p[0] - nx, p[1] - ny)}A{a} {a} 0 0 1 {P(t, p[0] + nx, p[1] + ny)}Z")
            continue
        rad, large, sweep = seg[3], seg[4], seg[5]
        hx, hy = (q[0] - p[0]) / 2, (q[1] - p[1]) / 2
        half = math.hypot(hx, hy)
        rad = max(rad, half)
        h = math.sqrt(max(0.0, rad * rad - half * half))
        sign = 1 if large != sweep else -1
        cx, cy = (p[0] + q[0]) / 2 + sign * h * (-hy / half), (p[1] + q[1]) / 2 + sign * h * (hx / half)
        left, right = (rad + r, rad - r) if sweep == 1 else (rad - r, rad + r)

        def off(pt, radius):
            return cx + (pt[0] - cx) / rad * radius, cy + (pt[1] - cy) / rad * radius

        pl, ql, pr, qr = off(p, left), off(q, left), off(p, right), off(q, right)
        out.append(f"M{P(t, *pl)}A{n(left * t.s)} {n(left * t.s)} 0 {large} {sweep} {P(t, *ql)}A{a} {a} 0 0 1 {P(t, *qr)}"
                   f"A{n(right * t.s)} {n(right * t.s)} 0 {large} {1 - sweep} {P(t, *pr)}A{a} {a} 0 0 1 {P(t, *pl)}Z")
    return out


# ---------------------------------------------------------------- the gizmo
def gizmo(gear="antenna", small=False, eyes="open", t=I):
    """Returns the layers of one gizmo on a 256 x 256 canvas: back and front take the light color, body the body color.

    small=True is the cut for 32 px and below: bigger gear, bigger eyes, shorter body.
    """
    back, body, front = [], [], []
    bx, bw, top = 28, 200, 88
    if gear == "antenna":
        stem, ball = ((117, 56, 22, 56), (128, 42, 32)) if small else ((121, 50, 14, 48), (128, 36, 26))
        top = 100 if small else 88
        body.append(rect(*stem, t))
        front.append(circle(*ball, t))
    elif gear == "crown":
        pts = ([(56, 116), (56, 26), (96, 62), (128, 18), (160, 62), (200, 26), (200, 116)] if small else
               [(60, 108), (60, 34), (98, 64), (128, 24), (158, 64), (196, 34), (196, 108)])
        back.append(fillet([rotate(p, -10, (128, 104)) for p in pts], 7, t))
        top = 98 if small else 88
    elif gear == "headset":
        if small:
            back += stroke_outline("M21 160V136A67 67 0 0 1 88 69H168A67 67 0 0 1 235 136V160", 22, t)
            front += [rrect(0, 136, 44, 80, 16, t), rrect(212, 136, 44, 80, 16, t)]
            # Boom microphone: an arm from the left ear cup to a capsule beside the mouth (a call-center headset).
            front += stroke_outline("M22 200V207A14 14 0 0 0 36 221H80", 14, t) + [pill(66, 208, 44, 26, t)]
            bx, bw, top = 44, 168, 96
        else:
            back += stroke_outline("M18 158V134A66 66 0 0 1 84 68H172A66 66 0 0 1 238 134V158", 14, t)
            front += [rrect(1, 140, 34, 68, 14, t), rrect(221, 140, 34, 68, 14, t)]
            front += stroke_outline("M18 196V204A12 12 0 0 0 30 216H76", 10, t) + [pill(68, 204, 38, 24, t)]
            bx, bw = 38, 180
    body.append(squircle(bx, top, bw, 244 - top, 56, t))
    mid = top + (244 - top) / 2
    if eyes == "closed":
        eye_boxes = [(76, mid, 40, 14), (140, mid, 40, 14)]
    else:
        ew, eh, gapx = (34, 62, 30) if small else (30, 56, 34)
        eye_boxes = [(128 - gapx / 2 - ew, mid - eh / 2, ew, eh), (128 + gapx / 2, mid - eh / 2, ew, eh)]
    return dict(back=back, body=body, front=front, eyes=eye_boxes, t=t)


def gizmo_color(g, light, body=VIOLET, eye=WHITE):
    s = f'<path fill="{light}" d="{"".join(g["back"])}"/>' if g["back"] else ""
    s += f'<path fill="{body}" d="{"".join(g["body"])}"/>'
    s += f'<path fill="{eye}" d="{"".join(pill(*e, g["t"]) for e in g["eyes"])}"/>'
    if g["front"]:
        s += f'<path fill="{light}" d="{"".join(g["front"])}"/>'
    return s


def gizmo_mono_d(g):
    """One compound path: everything clockwise, the eyes counterclockwise so they are real holes."""
    return "".join(g["back"] + g["body"] + g["front"]) + "".join(pill(*e, g["t"], ccw=True) for e in g["eyes"])


# ---------------------------------------------------------------- the wordmark (monoline lowercase, drawn here)
# Centerline skeletons: baseline y=0, x-height -96, ascender -150, descender 56. l/r are spacing classes.
BOWL = "M96 -48A48 48 0 1 0 0 -48A48 48 0 1 0 96 -48"
GLYPHS = {
    "i": dict(p=["M0 0V-96"], dot=(0, -146), x0=0, x1=0, l="s", r="s"),
    "t": dict(p=["M0 -140V-26A26 26 0 0 0 26 0H32", "M-22 -96H30"], x0=-6, x1=32, l="s", r="o"),
    "-": dict(p=["M0 -46H34"], x0=0, x1=34, l="o", r="o"),
    "k": dict(p=["M0 -150V0", "M0 -38L58 -96", "M8 -46L54 0"], x0=0, x1=58, l="s", r="k"),
    "a": dict(p=[BOWL, "M96 -96V0"], x0=0, x1=96, l="r", r="s"),
    "j": dict(p=["M0 -96V22A34 34 0 0 1 -34 56H-40"], dot=(0, -146), x0=0, x1=0, l="s", r="s"),
    "g": dict(p=[BOWL, "M96 -96V22A34 34 0 0 1 62 56H34"], x0=0, x1=96, l="r", r="s"),
    "e": dict(p=["M0 -48H96A48 48 0 1 0 81.9 -14.1"], x0=0, x1=96, l="r", r="r"),
    "r": dict(p=["M0 -96V0", "M0 -52A44 44 0 0 1 44 -96H50"], x0=0, x1=50, l="s", r="o"),
    "n": dict(p=["M0 -96V0", "M0 -52A44 44 0 0 1 88 -52V0"], x0=0, x1=88, l="s", r="s"),
    "m": dict(p=["M0 -96V0", "M0 -58A38 38 0 0 1 76 -58V0", "M76 -58A38 38 0 0 1 152 -58V0"], x0=0, x1=152, l="s", r="s"),
    "d": dict(p=[BOWL, "M96 -150V0"], x0=0, x1=96, l="r", r="s"),
    "p": dict(p=["M0 -96V56", BOWL], x0=0, x1=96, l="s", r="r"),
    "o": dict(p=[BOWL], x0=0, x1=96, l="r", r="r"),
}
WEIGHT = 26       # stroke width of the wordmark
DOT_R = 20        # radius of the three lights (and of every dot)
BASELINE = 178    # y of the baseline on a 256-high lockup
GIZMO_SCALE = 0.764  # in a lockup the body spans the x-height and the antenna light lines up with the dots
LOCKUP_GAP = 72   # horizontal lockup: room between the gizmo's body and the first letter


def gap(prev, nxt):
    a, b = GLYPHS[prev]["r"], GLYPHS[nxt]["l"]
    if a == "k":
        base = 32
    elif "o" in (a, b):
        base = 34
    elif a == "s" and b == "s":
        base = 54
    elif a == "r" and b == "r":
        base = 38
    else:
        base = 46
    return base + (WEIGHT - 20)


def layout(parts):
    """parts: list of words. Returns ([(char, x, word_index)], width) with x the glyph origin."""
    out, x, prev = [], WEIGHT / 2, None
    for wi, word in enumerate(parts):
        if wi:
            # A leading j hooks back under the space, so it needs more room.
            x += 58 + WEIGHT + (34 if word[0] == "j" else 0)
            prev = None
        for ch in word:
            g = GLYPHS[ch]
            x += (gap(prev, ch) if prev else 0) - g["x0"]
            out.append((ch, x, wi))
            x += g["x1"]
            prev = ch
    return out, x + WEIGHT / 2


def word_paths(placed, t):
    """Returns ({word_index: [outline subpaths]}, [(cx, cy, word_index)]) in final coordinates."""
    strokes, dots = {}, []
    for ch, x, wi in placed:
        g = GLYPHS[ch]
        for d in g["p"]:
            strokes.setdefault(wi, []).extend(stroke_outline(d, WEIGHT, t, dx=x))
        if "dot" in g:
            dots.append((x + g["dot"][0], g["dot"][1], wi))
    return strokes, dots


# ---------------------------------------------------------------- compositions
def svg(inner, w, h, title):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {n(w)} {n(h)}" width="{n(w)}" height="{n(h)}" '
            f'role="img" aria-labelledby="t"><title id="t">{html.escape(title)}</title>{inner}</svg>\n')


def compose(parts, gear, light, dot_colors, mode="color", arrangement="horizontal", symbol=True,
            word_colors=(NIGHT, VIOLET), mono="#000000", body=VIOLET):
    """One lockup. mode: color | dark (for dark backgrounds) | mono (single compound path in the mono color)."""
    placed, width = layout(parts)
    if arrangement == "stacked":
        ws = 0.66
        cw = math.ceil(width * ws + 48)
        gt = T(0.92, cw / 2 - 128 * 0.92, 8)
        wt = T(ws, 24, 8 + 244 * 0.92 + 34 + 166 * ws)
        ch = math.ceil(wt.ty + 69 * ws + 12)
    else:
        gx = 12 - 28 * GIZMO_SCALE if symbol else 0
        gt = T(GIZMO_SCALE, gx, BASELINE + WEIGHT / 2 - 244 * GIZMO_SCALE)
        wx = (gx + 228 * GIZMO_SCALE + LOCKUP_GAP) if symbol else 12
        wt = T(1, wx, BASELINE)
        cw, ch = math.ceil(wx + width + 12), 256
    strokes, dots = word_paths(placed, wt)
    g = gizmo(gear, t=gt) if symbol else None
    if mode == "mono":
        d = (gizmo_mono_d(g) if g else "") + "".join(sum(strokes.values(), []))
        d += "".join(circle(x, y, DOT_R, wt) for x, y, _ in dots)
        return f'<path fill="{mono}" d="{d}"/>', cw, ch
    colors = (WHITE, "#B9ABFF") if mode == "dark" else word_colors
    inner = gizmo_color(g, light, body) if g else ""
    for wi, subs in strokes.items():
        inner += f'<path fill="{colors[min(wi, len(colors) - 1)]}" d="{"".join(subs)}"/>'
    by_color = {}
    for i, (x, y, _) in enumerate(dots):
        by_color.setdefault(dot_colors[i % len(dot_colors)], []).append(circle(x, y, DOT_R, wt))
    for c, subs in by_color.items():
        inner += f'<path fill="{c}" d="{"".join(subs)}"/>'
    return inner, cw, ch


PRODUCTS = [
    ("agent", "ITKJ Endpoint Agent", ["itkj", "endpoint", "agent"], "antenna", GREEN),
    ("remote", "ITKJ Remote", ["itkj", "remote"], "headset", SKY),
    ("jit", "ITKJ JIT Admin", ["itkj", "jit", "admin"], "crown", AMBER),
]
STATES = [("attention", AMBER, VIOLET, "open"), ("alert", RED, VIOLET, "open"), ("offline", DIM, GRAY, "closed")]
# Vertical nudge that centers each standalone icon on its canvas: (regular, small cut).
ICON_DY = {"antenna": (0, 0), "headset": (-24, -23), "crown": (-8, 0)}


def icon(gear, small=False, eyes="open"):
    return gizmo(gear, small, eyes, T(1, 0, ICON_DY[gear][1 if small else 0]))


def write(rel, content):
    path = os.path.join(ROOT, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)
    return path


def build_svgs():
    made = {}
    master = ["it-kajigger"]
    lights = [GREEN, AMBER, RED]
    # logo: horizontal, stacked, wordmark only
    for arr, name, kw in (("horizontal", "it-kajigger-horizontal", {}), ("stacked", "it-kajigger-stacked", {}),
                          ("horizontal", "it-kajigger-wordmark", {"symbol": False})):
        for suffix, mode, mono in (("", "color", None), ("-on-dark", "dark", None), ("-black", "mono", "#000000"),
                                   ("-white", "mono", WHITE)):
            inner, w, h = compose(master, "antenna", GREEN, lights, mode=mode, arrangement=arr, mono=mono, **kw)
            made[f"{name}{suffix}"] = write(f"logo/{name}{suffix}.svg", svg(inner, w, h, "IT-Kajigger"))
    # symbol
    for small in (False, True):
        g = gizmo("antenna", small)
        tag = "-small" if small else ""
        made[f"itkj-symbol{tag}"] = write(f"logo/itkj-symbol{tag}.svg", svg(gizmo_color(g, GREEN), 256, 256, "IT-Kajigger"))
        for suffix, c in (("-black", "#000000"), ("-white", WHITE), ("-violet", VIOLET)):
            made[f"itkj-symbol{tag}{suffix}"] = write(
                f"logo/itkj-symbol{tag}{suffix}.svg", svg(f'<path fill="{c}" d="{gizmo_mono_d(g)}"/>', 256, 256, "IT-Kajigger"))
    # products: icon, small cut, lockup
    for key, title, words, gear, light in PRODUCTS:
        for small in (False, True):
            tag = "-small" if small else ""
            made[f"itkj-{key}{tag}"] = write(f"products/itkj-{key}{tag}.svg",
                                             svg(gizmo_color(icon(gear, small), light), 256, 256, title))
        for suffix, mode in (("", "color"), ("-on-dark", "dark")):
            inner, w, h = compose(words, gear, light, [light], mode=mode)
            made[f"itkj-{key}-lockup{suffix}"] = write(f"products/itkj-{key}-lockup{suffix}.svg", svg(inner, w, h, title))
    # agent states
    for state, light, body, eyes in STATES:
        for small in (False, True):
            tag = "-small" if small else ""
            made[f"itkj-agent-{state}{tag}"] = write(
                f"products/states/itkj-agent-{state}{tag}.svg",
                svg(gizmo_color(gizmo("antenna", small, eyes), light, body), 256, 256, f"ITKJ Endpoint Agent ({state})"))
    return made


# ---------------------------------------------------------------- raster output (needs the logo-design scripts)
def render(tools, src, dst, **size):
    args = [sys.executable, os.path.join(tools, "render_png.py"), src, "-o", dst]
    for k, v in size.items():
        args += [f"--{k}", str(v)]
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    subprocess.run(args, check=True, capture_output=True)


def build_raster(tools, made):
    from PIL import Image

    icon_sets = [(k, k) for k, *_ in PRODUCTS] + [(f"agent-{s}", f"agent-{s}") for s, *_ in STATES]
    sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
    for name, key in icon_sets:
        frames = []
        for size in sizes + [512]:
            src = made[f"itkj-{key}-small"] if size <= 32 else made[f"itkj-{key}"]
            dst = os.path.join(ROOT, "icons", "png", f"itkj-{name}-{size}.png")
            render(tools, src, dst, size=size)
            if size != 512:
                frames.append(Image.open(dst).convert("RGBA"))
        ico = os.path.join(ROOT, "icons", "windows", f"itkj-{name}.ico")
        os.makedirs(os.path.dirname(ico), exist_ok=True)
        frames[-1].save(ico, format="ICO", sizes=[(s, s) for s in sizes], append_images=frames[:-1])
    for key, width in (("it-kajigger-horizontal", 1600), ("it-kajigger-horizontal-on-dark", 1600),
                       ("it-kajigger-stacked", 1200), ("it-kajigger-stacked-on-dark", 1200)):
        src = made[key]
        with open(src, encoding="utf-8") as f:
            vb = re.search(r'viewBox="0 0 ([\d.]+) ([\d.]+)"', f.read())
        render(tools, src, os.path.join(ROOT, "logo", "png", f"{key}.png"), width=width,
               height=round(width * float(vb.group(2)) / float(vb.group(1))))
    subprocess.run([sys.executable, os.path.join(tools, "export_variants.py"), made["itkj-symbol"],
                    "--title", "IT-Kajigger", "--name", "itkj", "--icon-bg", NIGHT, "--icon-fg", "keep",
                    "--icon-scale", "0.7", "--favicon-source", made["itkj-symbol-small"], "--only", "favicon", "app-icon",
                    "--web-icons", "--out-dir", os.path.join(ROOT, "icons", "web")], check=True, capture_output=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--tools")
    opts = ap.parse_args()
    files = build_svgs()
    print(f"wrote {len(files)} SVG files under {ROOT}")
    if opts.tools:
        build_raster(opts.tools, files)
        print("rendered PNG, ICO, and web icon sets")
