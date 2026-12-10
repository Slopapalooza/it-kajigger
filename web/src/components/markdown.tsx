// Markdown rendering (sanitized) and a simple write/preview editor. Used by tickets and the knowledge base.
import DOMPurify from "dompurify";
import { marked } from "marked";
import { useMemo, useState } from "react";
import { cx, Textarea } from "./ui";

marked.setOptions({ gfm: true, breaks: true });

// A link that opens in a new tab must not give the opened page a handle on this one (or a Referer with the ticket URL).
DOMPurify.addHook("afterSanitizeAttributes", (node) => {
  if (node.tagName === "A" && node.getAttribute("target")) node.setAttribute("rel", "noopener noreferrer");
});

export function renderMarkdown(src: string): string {
  const html = marked.parse(src ?? "", { async: false }) as string;
  return DOMPurify.sanitize(html, { USE_PROFILES: { html: true }, FORBID_TAGS: ["style", "form", "input", "iframe"], ADD_ATTR: ["target"] });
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
