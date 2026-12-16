// An easter egg: click the gizmo in the sidebar's logo three times within ten seconds and Hattie McDoogal pops out
// to tell you to stop. Clicking the logo still goes home as usual; only the count is extra.
import { useCallback, useEffect, useRef, useState, type MouseEvent } from "react";
// The same picture of Hattie as the page that crashed while drawing.
import hattie from "@/assets/broken.webp";

const CLICKS = 3;
const WITHIN_MS = 10_000;
const SHOWN_MS = 6_000;

/**
 * Whether a click on the logo landed on the gizmo: the whole image when the sidebar shows only the gizmo, else the
 * square at the wordmark's left (the gizmo is 165 of the logo's 256 units of height wide).
 */
export function onGizmo(e: MouseEvent<HTMLElement>, gizmoOnly: boolean): boolean {
  const img = e.currentTarget.querySelector("img");
  if (!img) return false;
  if (gizmoOnly) return true;
  const r = img.getBoundingClientRect();
  return e.clientX >= r.left && e.clientX - r.left <= r.height * 0.7;
}

/**
 * Counts clicks on the gizmo: `click` records one, and `shown` turns true on the third within ten seconds. The first
 * click starts loading Hattie's picture, so she is ready when she pops out.
 */
export function useGizmoClicks() {
  const times = useRef<number[]>([]);
  const loading = useRef(false);
  const [shown, setShown] = useState(false);
  const click = () => {
    if (!loading.current) {
      loading.current = true;
      new Image().src = hattie;
    }
    const now = Date.now();
    times.current = [...times.current.filter((t) => now - t < WITHIN_MS), now];
    if (times.current.length >= CLICKS) {
      times.current = [];
      setShown(true);
    }
  };
  // Stable, so the popup's timer is not restarted each time the shell renders.
  const hide = useCallback(() => setShown(false), []);
  return { shown, click, hide };
}

/** Hattie and her speech bubble beside the logo. A click, Esc, or six seconds send her away. */
export function HattiePopup({ open, onClose }: { open: boolean; onClose: () => void }) {
  useEffect(() => {
    if (!open) return;
    const timer = window.setTimeout(onClose, SHOWN_MS);
    const esc = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", esc);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("keydown", esc);
    };
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div role="status" aria-live="polite" onClick={onClose}
      className="animate-hattie fixed top-14 left-4 z-[60] flex cursor-pointer items-start gap-2 print:hidden">
      <img src={hattie} alt="Hattie McDoogal" width={191} height={440}
        className="h-[220px] w-auto drop-shadow-[0_8px_16px_rgb(0_0_0/0.35)]" />
      <div className="relative mt-6 rounded-2xl bg-white px-4 py-2.5 text-[15px] font-semibold whitespace-nowrap text-ink-900 shadow-2xl">
        {/* The bubble's tail points at Hattie. */}
        <span className="absolute top-4 -left-2 size-4 rotate-45 bg-white" aria-hidden />
        <span className="relative">Stop clicking that kajigger</span>
      </div>
    </div>
  );
}
