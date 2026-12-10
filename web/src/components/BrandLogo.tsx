// The MSP's own logo (Administration > Settings > Company) on the pages clients and technicians sign in to.
import { useState } from "react";
import { cx } from "./ui";

/**
 * Whether an image is almost all light pixels (a white logo made for dark backgrounds), which would vanish on
 * the white pages it is shown on. The logo is served from this server, so reading its pixels is allowed.
 */
function isLight(img: HTMLImageElement): boolean {
  try {
    const w = Math.min(img.naturalWidth, 200);
    const h = Math.max(1, Math.round((img.naturalHeight / img.naturalWidth) * w));
    const canvas = document.createElement("canvas");
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    if (!ctx) return false;
    ctx.drawImage(img, 0, 0, w, h);
    const px = ctx.getImageData(0, 0, w, h).data;
    let sum = 0;
    let n = 0;
    for (let i = 0; i < px.length; i += 4) {
      if (px[i + 3] < 128) continue; // transparent
      sum += 0.2126 * px[i] + 0.7152 * px[i + 1] + 0.0722 * px[i + 2];
      n++;
    }
    return n > 0 && sum / n > 225;
  } catch {
    return false; // pixels not readable: show it as it is
  }
}

/**
 * The company logo, scaled to fit the box the className sets (max height and width). A light logo is shown on a
 * dark tile so it stays visible; a logo that fails to load is left out.
 */
export function BrandLogo({ src, alt = "", className, compact }: { src: string; alt?: string; className?: string; compact?: boolean }) {
  const [light, setLight] = useState(false);
  const [failed, setFailed] = useState(false);
  // A new logo address starts fresh: the last image's failure or lightness says nothing about this one.
  const [shownSrc, setShownSrc] = useState(src);
  if (shownSrc !== src) {
    setShownSrc(src);
    setLight(false);
    setFailed(false);
  }
  if (failed) return null;
  const img = (
    <img src={src} alt={alt} onLoad={(e) => setLight(isLight(e.currentTarget))} onError={() => setFailed(true)}
      className={cx("block object-contain object-left", className)} />
  );
  return light ? <span className={cx("inline-block shrink-0 bg-ink-900", compact ? "rounded-md px-2 py-1" : "rounded-lg px-3 py-2")}>{img}</span> : img;
}
