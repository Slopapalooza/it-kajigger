// The ITKJ gizmo as a function of position, so a build script can render it at any icon size without image files.
// The build scripts of the tray helper and the admin access UI pull this file in with include!.
//
// The shapes and colors are the brand kit's (design/brand/source/build.py, on a 256-unit canvas). When the kit
// changes, change the numbers here to match.

/// What the gizmo wears: it says which product the icon belongs to.
#[derive(Clone, Copy, PartialEq)]
#[allow(dead_code)] // each build script draws only one of them
enum Gear {
    /// ITKJ Endpoint Agent: an antenna with a green light.
    Antenna,
    /// ITKJ JIT Admin: a tilted amber crown.
    Crown,
}

const GIZMO_VIOLET: [f64; 4] = [107.0 / 255.0, 78.0 / 255.0, 1.0, 1.0];
const GIZMO_WHITE: [f64; 4] = [1.0, 1.0, 1.0, 1.0];
const GIZMO_GREEN: [f64; 4] = [47.0 / 255.0, 210.0 / 255.0, 122.0 / 255.0, 1.0];
const GIZMO_AMBER: [f64; 4] = [1.0, 200.0 / 255.0, 61.0 / 255.0, 1.0];

const CROWN: [(f64, f64); 7] = [
    (60.0, 108.0),
    (60.0, 34.0),
    (98.0, 64.0),
    (128.0, 24.0),
    (158.0, 64.0),
    (196.0, 34.0),
    (196.0, 108.0),
];
const CROWN_SMALL: [(f64, f64); 7] = [
    (56.0, 116.0),
    (56.0, 26.0),
    (96.0, 62.0),
    (128.0, 18.0),
    (160.0, 62.0),
    (200.0, 26.0),
    (200.0, 116.0),
];

/// Color of one point of the icon; coordinates run from 0 to 1, and everything outside the gizmo is transparent.
/// `small` picks the drawing for 32 pixels and below: a bigger light or crown, bigger eyes, and a shorter body.
fn gizmo(x: f64, y: f64, gear: Gear, small: bool) -> [f64; 4] {
    // The kit lifts the crowned gizmo 8 units so the icon sits centered on its canvas.
    let lift = if gear == Gear::Crown && !small { 8.0 } else { 0.0 };
    let (px, py) = (x * 256.0, y * 256.0 + lift);
    let top = match (gear, small) {
        (Gear::Antenna, true) => 100.0,
        (Gear::Crown, true) => 98.0,
        _ => 88.0,
    };
    let (eye_w, eye_h, eye_gap) = if small { (34.0, 62.0, 30.0) } else { (30.0, 56.0, 34.0) };
    let eye_top = top + (244.0 - top) / 2.0 - eye_h / 2.0;
    if in_pill(px, py, 128.0 - eye_gap / 2.0 - eye_w, eye_top, eye_w, eye_h)
        || in_pill(px, py, 128.0 + eye_gap / 2.0, eye_top, eye_w, eye_h)
    {
        return GIZMO_WHITE;
    }
    if gear == Gear::Antenna {
        let (ball_y, ball_r) = if small { (42.0, 32.0) } else { (36.0, 26.0) };
        if (px - 128.0).hypot(py - ball_y) <= ball_r {
            return GIZMO_GREEN;
        }
        let (stem_x, stem_top, stem_w, stem_h) = if small {
            (117.0, 56.0, 22.0, 56.0)
        } else {
            (121.0, 50.0, 14.0, 48.0)
        };
        if px >= stem_x && px <= stem_x + stem_w && py >= stem_top && py <= stem_top + stem_h {
            return GIZMO_VIOLET;
        }
    }
    if in_body(px, py, 28.0, top, 200.0, 244.0 - top) {
        return GIZMO_VIOLET;
    }
    if gear == Gear::Crown {
        // The crown leans 10 degrees to the left around (128, 104); turn the point the other way instead.
        let (sin, cos) = 10f64.to_radians().sin_cos();
        let (dx, dy) = (px - 128.0, py - 104.0);
        let turned = (128.0 + dx * cos - dy * sin, 104.0 + dx * sin + dy * cos);
        if in_rounded_polygon(turned, if small { &CROWN_SMALL } else { &CROWN }, 7.0) {
            return GIZMO_AMBER;
        }
    }
    [0.0; 4]
}

/// Whether the point is inside an upright bar with fully rounded ends.
fn in_pill(px: f64, py: f64, x: f64, y: f64, w: f64, h: f64) -> bool {
    let r = w / 2.0;
    (px - (x + r)).hypot(py - py.clamp(y + r, y + h - r)) <= r
}

/// Whether the point is inside the body: a rectangle whose corners ease in instead of turning on a plain arc. The
/// kit draws each corner as a curve that starts 1.28 x 56 units before it; a superellipse with the exponent below
/// stays within half a unit of that curve.
fn in_body(px: f64, py: f64, x: f64, y: f64, w: f64, h: f64) -> bool {
    let a = (1.28f64 * 56.0).min(w / 2.0).min(h / 2.0);
    let dx = ((px - (x + w / 2.0)).abs() - (w / 2.0 - a)).max(0.0);
    let dy = ((py - (y + h / 2.0)).abs() - (h / 2.0 - a)).max(0.0);
    (dx / a).powf(2.667) + (dy / a).powf(2.667) <= 1.0
}

/// Whether the point is inside a clockwise polygon whose corners are all rounded to radius `r`.
fn in_rounded_polygon(p: (f64, f64), pts: &[(f64, f64)], r: f64) -> bool {
    let n = pts.len();
    let mut inside = false;
    for i in 0..n {
        let (a, b) = (pts[i], pts[(i + 1) % n]);
        if (a.1 > p.1) != (b.1 > p.1) && p.0 < (b.0 - a.0) * (p.1 - a.1) / (b.1 - a.1) + a.0 {
            inside = !inside;
        }
    }
    for i in 0..n {
        let (prev, cur, next) = (pts[(i + n - 1) % n], pts[i], pts[(i + 1) % n]);
        let (v1, v2) = ((prev.0 - cur.0, prev.1 - cur.1), (next.0 - cur.0, next.1 - cur.1));
        let (l1, l2) = (v1.0.hypot(v1.1), v2.0.hypot(v2.1));
        let (u1, u2) = ((v1.0 / l1, v1.1 / l1), (v2.0 / l2, v2.1 / l2));
        let half = (u1.0 * u2.0 + u1.1 * u2.1).clamp(-1.0, 1.0).acos() / 2.0;
        // Each side gives up `cut` units to the corner, never more than 45% of its length.
        let cut = (r / half.tan()).min(0.45 * l1).min(0.45 * l2);
        // Where the point lies between the two sides, measured from the corner.
        let q = (p.0 - cur.0, p.1 - cur.1);
        let det = u1.0 * u2.1 - u1.1 * u2.0;
        let (s1, s2) = ((q.0 * u2.1 - q.1 * u2.0) / det, (u1.0 * q.1 - u1.1 * q.0) / det);
        if s1 < 0.0 || s2 < 0.0 || q.0 * u1.0 + q.1 * u1.1 > cut || q.0 * u2.0 + q.1 * u2.1 > cut {
            continue;
        }
        // The arc's center lies on the bisector of the corner.
        let bisector = (u1.0 + u2.0, u1.1 + u2.1);
        let reach = cut / half.cos() / bisector.0.hypot(bisector.1);
        let center = (cur.0 + bisector.0 * reach, cur.1 + bisector.1 * reach);
        if (p.0 - center.0).hypot(p.1 - center.1) > cut * half.tan() {
            // The point is between the corner and its arc: cut away at an outward corner, filled in at an inward one.
            let outward = (cur.0 - prev.0) * (next.1 - cur.1) - (cur.1 - prev.1) * (next.0 - cur.0) > 0.0;
            inside = !outward;
        }
    }
    inside
}
