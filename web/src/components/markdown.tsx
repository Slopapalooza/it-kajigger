// Markdown rendering (sanitized) and a simple write/preview editor. Used by tickets and the knowledge base.
import DOMPurify from "dompurify";
import { marked } from "marked";
import { useMemo, useState } from "react";
import { cx, Textarea } from "./ui";

marked.setOptions({ gfm: true, breaks: true });

// Ticket text can come from anyone who emails a ticket mailbox, so the HTML that Markdown passes through is held to
// what Markdown itself writes plus a few harmless text tags. No style, class, or id (they could draw a fake sign-in
// page over the whole application), no form controls, dialogs, popovers, or media.
const ALLOWED_TAGS = [
  "a", "abbr", "b", "blockquote", "br", "caption", "cite", "code", "col", "colgroup", "dd", "del", "details", "dfn", "div",
  "dl", "dt", "em", "figcaption", "figure", "h1", "h2", "h3", "h4", "h5", "h6", "hr", "i", "img", "ins", "kbd", "li",
  "mark", "ol", "p", "pre", "q", "s", "samp", "small", "span", "strong", "sub", "summary", "sup", "table", "tbody",
  "td", "tfoot", "th", "thead", "time", "tr", "u", "ul", "var", "wbr",
];
const ALLOWED_ATTR = [
  "align", "alt", "cite", "colspan", "datetime", "dir", "height", "href", "lang", "open", "rel", "rowspan", "scope", "span",
  "src", "start", "target", "title", "width",
];

// An image must not make the browser call the API with the technician's cookie each time the text is shown (a GET
// such as reading a one-time code is audited under their name).
function isApiPath(src: string): boolean {
  try {
    const u = new URL(src, window.location.href);
    return u.origin === window.location.origin && /^\/+(api|agent)(\/|$)/i.test(decodeURIComponent(u.pathname));
  } catch {
    return true;
  }
}

DOMPurify.addHook("afterSanitizeAttributes", (node) => {
  // A link that opens in a new tab must not give the opened page a handle on this one (or a Referer with the ticket URL).
  if (node.tagName === "A" && node.getAttribute("target")) node.setAttribute("rel", "noopener noreferrer");
  if (node.tagName === "IMG" && isApiPath(node.getAttribute("src") ?? "")) node.removeAttribute("src");
});

export function renderMarkdown(src: string): string {
  const html = marked.parse(src ?? "", { async: false }) as string;
  return DOMPurify.sanitize(html, { ALLOWED_TAGS, ALLOWED_ATTR, ALLOW_DATA_ATTR: false, ALLOW_ARIA_ATTR: false });
}

export function Markdown({ children, className }: { children: string | null | undefined; className?: string }) {
  const html = useMemo(() => renderMarkdown(children ?? ""), [children]);
  if (!children?.trim()) return null;
  return <div className={cx("prose-kj", className)} dangerouslySetInnerHTML={{ __html: html }} />;
}

export function MarkdownEditor({ value, onChange, rows = 8, placeholder, autoFocus }: {
  value: string; onChange: (v: string) => void; rows?: number; placeholder?: string; autoFocus?: boolean;
}) {
  const [preview, setPreview] = useState(false);
  return (
    <div>
      <div className="mb-1.5 flex items-center gap-1 text-[12.5px]">
        {(["Write", "Preview"] as const).map((label, i) => (
          <button
            key={label}
            type="button"
            onClick={() => setPreview(i === 1)}
            className={cx("rounded px-2 py-0.5 font-medium", preview === (i === 1) ? "bg-ink-200 text-ink-900" : "text-ink-500 hover:text-ink-800")}
          >
            {label}
          </button>
        ))}
        <span className="ml-auto text-ink-400">Markdown supported</span>
      </div>
      {preview ? (
        <div className="min-h-24 rounded-md border border-ink-200 bg-ink-50/50 px-3 py-2">
          {value.trim() ? <Markdown>{value}</Markdown> : <p className="text-[13px] text-ink-400">Nothing to preview.</p>}
        </div>
      ) : (
        <Textarea rows={rows} value={value} placeholder={placeholder} autoFocus={autoFocus} onChange={(e) => onChange(e.target.value)} />
      )}
    </div>
  );
}
