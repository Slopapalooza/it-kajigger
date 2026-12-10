// Copying text to the clipboard, including on plain HTTP, where browsers leave out the Clipboard API.

/** Copies text and reports whether the browser accepted it. Call it from a click handler. */
export async function copyText(text: string): Promise<boolean> {
  if (window.isSecureContext && navigator.clipboard) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Blocked by a permission policy: try the older way below.
    }
  }
  return copyWithTextarea(text);
}

// Most installs are reached over plain HTTP on a LAN address, so this path is the usual one. The hidden textarea
// goes inside the open dialog, if any: a dialog keeps focus inside itself and would pull it straight back off a
// textarea added elsewhere, leaving nothing selected (the browser then copies nothing and still reports success).
function copyWithTextarea(text: string): boolean {
  const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  const host = previous?.closest<HTMLElement>("[role=dialog], [role=alertdialog]") ?? document.body;
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.readOnly = true;
  ta.setAttribute("aria-hidden", "true");
  ta.style.cssText = "position:fixed;top:0;left:0;width:1px;height:1px;padding:0;border:0;opacity:0;pointer-events:none";
  host.appendChild(ta);
  let ok = false;
  try {
    ta.focus({ preventScroll: true });
    ta.select();
    ta.setSelectionRange(0, text.length);
    ok = document.activeElement === ta && document.execCommand("copy");
  } catch {
    ok = false;
  } finally {
    ta.remove();
    previous?.focus({ preventScroll: true });
  }
  return ok;
}
