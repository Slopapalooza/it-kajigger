#!/usr/bin/env python3
"""Generates the ITKJ Remote icon files and puts them into a RustDesk source tree.

Usage:
    python make_icons.py <path to the patched rustdesk checkout>

Standard library only. The icon is the IT-Kajigger gizmo wearing a call-center headset: a violet body
with two eyes, a sky-blue headband with ear cups, and a boom microphone, on a transparent background.
It is drawn here from those few shapes, so every raster file can be regenerated from this script.

The numbers are the brand kit's (design/brand/source/build.py, the "headset" gear). The two SVG files
beside this script are copies of the kit's files: icon.svg of design/brand/products/itkj-remote.svg and
logo-header.svg of design/brand/products/itkj-remote-lockup.svg. When the kit changes, change the
numbers here and copy the two files again.

Files written, relative to the checkout:
    res/icon.ico, res/tray-icon.ico                 ICO with PNG entries: 16, 32, 48, 64, 128, 256
    flutter/windows/runner/resources/app_icon.ico   same
    res/32x32.png, res/64x64.png, res/128x128.png, res/128x128@2x.png (256)
    res/icon.png, res/mac-icon.png (1024)
    res/logo.svg, res/scalable.svg, flutter/assets/icon.svg   copies of icon.svg
    res/logo-header.svg                                       copy of logo-header.svg
"""

import math
import os
import shutil
import struct
import sys
import zlib

VIOLET = (0x6B, 0x4E, 0xFF)  # the body
SKY = (0x5C, 0xC8, 0xFF)     # the headset
WHITE = (0xFF, 0xFF, 0xFF)   # the eyes

# Geometry on a 256 x 256 canvas. SMALL is the drawing for 32 pixels and below: a thicker headset,
# bigger eyes, and a shorter body. "lift" moves the drawing up so it sits centered on the canvas.
REGULAR = {
    'lift': 24.0,
    'body': (38.0, 88.0, 218.0, 244.0),            # x0, y0, x1, y1; the corners ease in (see in_body)
    'eyes': ((81.0, 138.0, 111.0, 194.0), (145.0, 138.0, 175.0, 194.0)),  # upright bars, round ends
    'band': (18.0, 238.0, 68.0, 66.0, 158.0, 7.0),  # left x, right x, top y, corner radius, bottom y, half width
    'cups': ((1.0, 140.0, 35.0, 208.0, 14.0), (221.0, 140.0, 255.0, 208.0, 14.0)),  # x0, y0, x1, y1, radius
    'boom': (18.0, 196.0, 12.0, 216.0, 76.0, 5.0),  # x, top y, bend radius, y of the arm, end x, half width
    'mic': (68.0, 204.0, 106.0, 228.0),             # lying bar, round ends
}
SMALL = {
    'lift': 23.0,
    'body': (44.0, 96.0, 212.0, 244.0),
    'eyes': ((79.0, 139.0, 113.0, 201.0), (143.0, 139.0, 177.0, 201.0)),
    'band': (21.0, 235.0, 69.0, 67.0, 160.0, 11.0),
    'cups': ((0.0, 136.0, 44.0, 216.0, 16.0), (212.0, 136.0, 256.0, 216.0, 16.0)),
    'boom': (22.0, 200.0, 14.0, 221.0, 80.0, 7.0),
    'mic': (66.0, 208.0, 110.0, 234.0),
}
SMALL_UP_TO = 32

ICO_SIZES = (16, 32, 48, 64, 128, 256)


def segment_distance(x, y, ax, ay, bx, by):
    """Distance from (x, y) to the line segment a-b."""
    ex, ey = bx - ax, by - ay
    px, py = x - ax, y - ay
    length = ex * ex + ey * ey
    t = 0.0 if length == 0.0 else max(0.0, min(1.0, (px * ex + py * ey) / length))
    return math.hypot(px - ex * t, py - ey * t)


def in_rounded_rect(x, y, shape):
    x0, y0, x1, y1, r = shape
    if x < x0 or x > x1 or y < y0 or y > y1:
        return False
    dx = max(abs(x - (x0 + x1) / 2.0) - ((x1 - x0) / 2.0 - r), 0.0)
    dy = max(abs(y - (y0 + y1) / 2.0) - ((y1 - y0) / 2.0 - r), 0.0)
    return dx * dx + dy * dy <= r * r


def in_bar(x, y, bar):
    """A bar with fully rounded ends, upright or lying."""
    x0, y0, x1, y1 = bar
    if x < x0 or x > x1 or y < y0 or y > y1:
        return False
    r = min(x1 - x0, y1 - y0) / 2.0
    return segment_distance(x, y, x0 + r, y0 + r, x1 - r, y1 - r) <= r


def in_body(x, y, body):
    """The body: a rectangle whose corners ease in instead of turning on a plain arc.

    The kit draws each corner as a curve that starts 1.28 x 56 units before it; a superellipse with
    this exponent stays within half a unit of that curve.
    """
    x0, y0, x1, y1 = body
    if x < x0 or x > x1 or y < y0 or y > y1:
        return False
    hw, hh = (x1 - x0) / 2.0, (y1 - y0) / 2.0
    a = min(1.28 * 56.0, hw, hh)
    dx = abs(x - (x0 + hw)) - (hw - a)
    dy = abs(y - (y0 + hh)) - (hh - a)
    if dx <= 0.0 or dy <= 0.0:
        return True
    return (dx / a) ** 2.667 + (dy / a) ** 2.667 <= 1.0


def in_band(x, y, band):
    """The headband: up one side, over the top on two round corners, and down the other side."""
    left, right, top, r, bottom, half = band
    if x < left - half or x > right + half or y < top - half or y > bottom + half:
        return False
    cy = top + r
    if y >= cy:
        d = min(segment_distance(x, y, left, cy, left, bottom), segment_distance(x, y, right, cy, right, bottom))
    elif x < left + r:
        d = abs(math.hypot(x - (left + r), y - cy) - r)
    elif x > right - r:
        d = abs(math.hypot(x - (right - r), y - cy) - r)
    else:
        d = abs(y - top)
    return d <= half


def in_boom(x, y, boom):
    """The microphone arm: down from the left ear cup, around a bend, and across to the microphone."""
    bx, top, r, arm_y, end, half = boom
    if x < bx - half or x > end + half or y < top - half or y > arm_y + half:
        return False
    cx, cy = bx + r, arm_y - r
    if x >= cx:
        d = segment_distance(x, y, cx, arm_y, end, arm_y)
    elif y <= cy:
        d = segment_distance(x, y, bx, top, bx, cy)
    else:
        d = abs(math.hypot(x - cx, y - cy) - r)
    return d <= half


def color_at(x, y, g):
    """The color at a point of the 256-unit canvas, front to back, or None where the icon is clear."""
    y += g['lift']
    if in_rounded_rect(x, y, g['cups'][0]) or in_rounded_rect(x, y, g['cups'][1]):
        return SKY
    if in_bar(x, y, g['mic']) or in_boom(x, y, g['boom']):
        return SKY
    if in_bar(x, y, g['eyes'][0]) or in_bar(x, y, g['eyes'][1]):
        return WHITE
    if in_body(x, y, g['body']):
        return VIOLET
    if in_band(x, y, g['band']):
        return SKY
    return None


QUAD = ((0.25, 0.25), (0.75, 0.25), (0.25, 0.75), (0.75, 0.75))
FINE = (0.125, 0.375, 0.625, 0.875)
CLEAR = bytes(4)


def render(size):
    """Returns the icon as size x size RGBA bytes (straight alpha)."""
    g = SMALL if size <= SMALL_UP_TO else REGULAR
    step = 256.0 / size
    rows = bytearray()
    for py in range(size):
        for px in range(size):
            if size > 64:
                # Four samples settle every pixel that no edge runs through.
                first = color_at((px + 0.25) * step, (py + 0.25) * step, g)
                if all(color_at((px + fx) * step, (py + fy) * step, g) == first for fx, fy in QUAD[1:]):
                    rows += CLEAR if first is None else bytes(first) + b'\xff'
                    continue
            red = green = blue = hits = 0
            for fy in FINE:
                for fx in FINE:
                    c = color_at((px + fx) * step, (py + fy) * step, g)
                    if c is not None:
                        red, green, blue, hits = red + c[0], green + c[1], blue + c[2], hits + 1
            if hits == 0:
                rows += CLEAR
            else:
                rows += bytes((int(red / hits + 0.5), int(green / hits + 0.5), int(blue / hits + 0.5),
                               int(hits * 255.0 / 16.0 + 0.5)))
    return bytes(rows)


def png_bytes(size, rgba):
    def chunk(kind, data):
        body = kind + data
        return struct.pack('>I', len(data)) + body + struct.pack('>I', zlib.crc32(body) & 0xFFFFFFFF)

    stride = size * 4
    raw = bytearray()
    for row in range(size):
        raw.append(0)  # filter type: none
        raw += rgba[row * stride:(row + 1) * stride]
    header = struct.pack('>IIBBBBB', size, size, 8, 6, 0, 0, 0)  # 8-bit RGBA
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', header)
            + chunk(b'IDAT', zlib.compress(bytes(raw), 9)) + chunk(b'IEND', b''))


def ico_bytes(pngs):
    """pngs: list of (size, PNG bytes). Each entry is stored as PNG, which Windows Vista and later read."""
    out = struct.pack('<HHH', 0, 1, len(pngs))
    offset = 6 + 16 * len(pngs)
    for size, data in pngs:
        dim = 0 if size >= 256 else size
        out += struct.pack('<BBBBHHII', dim, dim, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    for _, data in pngs:
        out += data
    return out


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'wb') as f:
        f.write(data)
    print('wrote', path)


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    tree = sys.argv[1]
    if not os.path.isfile(os.path.join(tree, 'Cargo.toml')):
        print('Not a rustdesk checkout:', tree)
        return 2
    here = os.path.dirname(os.path.abspath(__file__))

    pngs = {}
    for size in sorted(set(ICO_SIZES) | {1024}):
        print('rendering', size)
        pngs[size] = png_bytes(size, render(size))

    ico = ico_bytes([(size, pngs[size]) for size in ICO_SIZES])
    for rel in ('res/icon.ico', 'res/tray-icon.ico',
                'flutter/windows/runner/resources/app_icon.ico'):
        write(os.path.join(tree, rel), ico)
    for rel, size in (('res/32x32.png', 32), ('res/64x64.png', 64), ('res/128x128.png', 128),
                      ('res/128x128@2x.png', 256), ('res/icon.png', 1024),
                      ('res/mac-icon.png', 1024)):
        write(os.path.join(tree, rel), pngs[size])

    for rel in ('res/logo.svg', 'res/scalable.svg', 'flutter/assets/icon.svg'):
        shutil.copyfile(os.path.join(here, 'icon.svg'), os.path.join(tree, rel))
        print('copied icon.svg to', rel)
    shutil.copyfile(os.path.join(here, 'logo-header.svg'),
                    os.path.join(tree, 'res/logo-header.svg'))
    print('copied logo-header.svg to res/logo-header.svg')
    return 0


if __name__ == '__main__':
    sys.exit(main())
