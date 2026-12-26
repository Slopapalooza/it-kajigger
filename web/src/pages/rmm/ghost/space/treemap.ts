// The geometry of the size map: rectangles whose areas are in proportion to `values`, as close to squares as they get.
export type Rect = { x: number; y: number; w: number; h: number };

/** `values` are positive, largest first. Rows are filled along the shorter side while that makes their tiles squarer. */
export function squarify(values: number[], width: number, height: number): Rect[] {
  const total = values.reduce((a, b) => a + b, 0);
  if (!(total > 0) || width <= 0 || height <= 0) return [];
  const areas = values.map((v) => (v / total) * width * height);
  const out: Rect[] = [];
  let [x, y, w, h] = [0, 0, width, height];
  for (let i = 0; i < areas.length; ) {
    const side = Math.max(1e-6, Math.min(w, h));
    const longest = (sum: number, min: number, max: number) => Math.max((side * side * max) / (sum * sum), (sum * sum) / (side * side * min));
    let sum = areas[i]!;
    let min = sum;
    let max = sum;
    let end = i + 1;
    while (end < areas.length) {
      const a = areas[end]!;
      if (longest(sum + a, Math.min(min, a), Math.max(max, a)) > longest(sum, min, max)) break;
      sum += a;
      min = Math.min(min, a);
      max = Math.max(max, a);
      end++;
    }
    const thick = sum / side;
    let at = 0;
    for (; i < end; i++) {
      const long = areas[i]! / thick;
      out.push(w >= h ? { x, y: y + at, w: thick, h: long } : { x: x + at, y, w: long, h: thick });
      at += long;
    }
    if (w >= h) { x += thick; w -= thick; } else { y += thick; h -= thick; }
  }
  return out;
}
