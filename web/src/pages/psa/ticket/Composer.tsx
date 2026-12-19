// Reply composer: public reply or internal note, time worked, optional status change, and file attachments.
import { Lock, MessageSquare, Paperclip, Send, X } from "lucide-react";
import { useRef, useState, type DragEvent } from "react";
import { MarkdownEditor } from "@/components/markdown";
import { Button, cx, ErrorNote, HelpTip, Input, Select, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { fmtBytes } from "@/lib/format";
import { FileTypeIcon, MAX_UPLOAD_BYTES } from "../fileTypes";
import type { TicketCtx } from "./Thread";
import { statusLabel, type TicketDetail, type TicketStatus } from "./types";
import { WorkTypeSelect } from "../time";
import { CannedReplyPicker } from "../canned/Picker";
import { focusAt, insertText } from "../canned/shared";

export function Composer({ ctx }: { ctx: TicketCtx }) {
  const { ticket } = ctx;
  const { toast } = useFeedback();
  const [kind, setKind] = useState<"public" | "internal">("public");
  const [body, setBody] = useState("");
  const [minutes, setMinutes] = useState("");
  const [workType, setWorkType] = useState<number | null>(null);
  const [status, setStatus] = useState<"" | TicketStatus>("");
  const [files, setFiles] = useState<File[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [dragging, setDragging] = useState(false);
  const [editorKey, setEditorKey] = useState(0);
  const fileInput = useRef<HTMLInputElement>(null);
  const editorBox = useRef<HTMLDivElement>(null);
  // Where a canned reply goes: the editor's selection when the picker opened (focus then moves to the picker).
  const selection = useRef<{ start: number; end: number } | null>(null);
  const textarea = () => editorBox.current?.querySelector("textarea");
  const rememberSelection = () => {
    const ta = textarea();
    selection.current = ta && document.activeElement === ta ? { start: ta.selectionStart, end: ta.selectionEnd } : null;
  };
  const insertCanned = (text: string) => {
    const at = selection.current ?? { start: body.length, end: body.length };
    const next = insertText(body, text, Math.min(at.start, body.length), Math.min(at.end, body.length));
    setBody(next.value);
    focusAt(textarea(), next.caret);
  };

  const addFiles = (list: FileList | File[] | null) => {
    if (!list) return;
    const incoming = [...list];
    const tooBig = incoming.filter((f) => f.size > MAX_UPLOAD_BYTES);
    const empty = incoming.filter((f) => f.size === 0);
    if (tooBig.length) toast(`${tooBig.map((f) => f.name).join(", ")}: larger than the 50 MiB upload limit.`, "error");
    if (empty.length) toast(`${empty.map((f) => f.name).join(", ")}: empty files cannot be uploaded.`, "error");
    setFiles((cur) => [...cur, ...incoming.filter((f) => f.size > 0 && f.size <= MAX_UPLOAD_BYTES)]);
  };
  const onDrop = (e: DragEvent) => {
    e.preventDefault();
    setDragging(false);
    addFiles(e.dataTransfer.files);
  };

  const statusOptions = (["open", "on_hold", "resolved"] as const).filter((s) => s !== ticket.status);
  const hasBody = body.trim() !== "";
  const nothing = !hasBody && files.length === 0 && !status;

  const send = async () => {
    const m = minutes.trim() === "" ? 0 : Number(minutes);
    if (!Number.isInteger(m) || m < 0 || m > 10080) return setError(new Error("Minutes worked must be a whole number between 0 and 10080."));
    if (m > 0 && !hasBody) return setError(new Error("Write a reply or note to record time worked against."));
    if (nothing) return setError(new Error("Write a reply, attach a file, or choose a status."));
    setBusy(true);
    setError(null);
    let pending = [...files];
    try {
      // Files first: if an upload fails, the text is still in the editor.
      for (const f of files) {
        const form = new FormData();
        form.append("file", f);
        form.append("entity_type", "ticket");
        form.append("entity_id", String(ticket.id));
        // Files sent with an internal note stay with the technicians, like the note.
        form.append("internal", kind === "internal" ? "true" : "false");
        await api.upload("/files", form);
        pending = pending.filter((x) => x !== f);
        setFiles(pending);
      }
      let next: TicketDetail | null = null;
      if (hasBody) {
        next = await api.post<TicketDetail>(`/tickets/${ticket.id}/replies`, { body, kind, minutes_worked: m, work_type_id: workType, ...(status ? { status } : {}) });
      } else if (status) {
        next = await api.patch<TicketDetail>(`/tickets/${ticket.id}`, { status });
      }
      if (next) ctx.apply(next);
      else ctx.refetch();
      toast(hasBody ? (kind === "internal" ? "Internal note added" : "Reply added") : files.length ? (kind === "internal" ? "Internal files attached" : "Files attached") : "Status updated");
      setBody("");
      setMinutes("");
      setStatus("");
      setEditorKey((k) => k + 1);
    } catch (e) {
      setError(new Error(errorMessage(e)));
      if (pending.length !== files.length) ctx.refetch();
    } finally {
      setBusy(false);
    }
  };

  const internal = kind === "internal";
  const audience = internal
    ? "Only technicians see internal notes and the files attached with them."
    : "Emailed to the contact and watchers. The reply and its files are shown in the portal.";
  const label = hasBody || (!files.length && !status)
    ? (internal ? "Add note" : "Send reply") + (status ? ` and set ${statusLabel[status]}` : "")
    : files.length ? `Attach ${files.length === 1 ? "file" : "files"}` : `Set ${statusLabel[status]}`;

  return (
    <div
      onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
      onDragLeave={() => setDragging(false)}
      onDrop={onDrop}
      className={cx(
        "rounded-xl border bg-white shadow-card transition-colors",
        dragging ? "border-brand-400 ring-2 ring-brand-500/20" : internal ? "border-amber-300" : "border-ink-200",
      )}
    >
      <div className={cx("flex flex-wrap items-center gap-2 rounded-t-xl border-b px-3.5 py-2", internal ? "border-amber-200 bg-amber-50" : "border-ink-100")}>
        <div className="inline-flex rounded-lg bg-ink-100 p-0.5 text-[13px]" role="tablist" aria-label="Reply type">
          {([["public", "Public reply", MessageSquare], ["internal", "Internal note", Lock]] as const).map(([k, text, Icon]) => (
            <button
              key={k}
              type="button"
              role="tab"
              aria-selected={kind === k}
              onClick={() => setKind(k)}
              className={cx("inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 font-medium whitespace-nowrap transition-colors", kind === k ? (k === "internal" ? "bg-amber-200 text-amber-950 shadow-sm" : "bg-white text-ink-900 shadow-sm") : "text-ink-500 hover:text-ink-800")}
            >
              <Icon className="size-3.5" />{text}
            </button>
          ))}
        </div>
        {/* Who sees it: in words where the header has room, behind a "?" where it does not. */}
        <span className="hidden text-[12.5px] text-ink-500 min-[1400px]:inline">{audience}</span>
        <HelpTip className="min-[1400px]:hidden">{audience}</HelpTip>
        <div className="ml-auto">
          <CannedReplyPicker ticketId={ticket.id} clientId={ticket.client_id} onOpen={rememberSelection} onInsert={insertCanned} disabled={busy} />
        </div>
      </div>
      <div className="space-y-3 px-3.5 py-3">
        <div ref={editorBox}>
          <MarkdownEditor key={editorKey} value={body} onChange={setBody} rows={6} placeholder={internal ? "Add a note for other technicians…" : "Write a reply…"} />
        </div>
        {files.length > 0 && (
          <ul className="flex flex-wrap gap-1.5">
            {files.map((f, i) => (
              <li key={i} className="inline-flex items-center gap-1.5 rounded-md border border-ink-200 bg-ink-50 py-1 pr-1 pl-2 text-[12.5px]">
                <FileTypeIcon file={{ name: f.name, mime: f.type }} />
                <span className="max-w-52 truncate font-medium text-ink-800">{f.name}</span>
                <span className="text-ink-400">{fmtBytes(f.size)}</span>
                <button type="button" aria-label={`Remove ${f.name}`} disabled={busy} onClick={() => setFiles(files.filter((_, j) => j !== i))} className="flex size-5 items-center justify-center rounded text-ink-400 hover:bg-ink-200 hover:text-ink-800">
                  <X className="size-3.5" />
                </button>
              </li>
            ))}
          </ul>
        )}
        <ErrorNote error={error} />
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          <input ref={fileInput} type="file" multiple className="hidden" onChange={(e) => { addFiles(e.target.files); e.target.value = ""; }} />
          <Button size="sm" icon={Paperclip} onClick={() => fileInput.current?.click()} disabled={busy}>Attach files</Button>
          <label className="inline-flex items-center gap-1.5 text-[12.5px] whitespace-nowrap text-ink-600">
            Minutes worked
            <Input type="number" min={0} max={10080} step={1} value={minutes} onChange={(e) => setMinutes(e.target.value)} className="h-7! w-16! px-2!" placeholder="0" />
          </label>
          {Number(minutes) > 0 && <WorkTypeSelect value={workType} onChange={setWorkType} className="w-40 [&_select]:h-7 [&_select]:text-[13px]" />}
          <label className="inline-flex items-center gap-1.5 text-[12.5px] whitespace-nowrap text-ink-600">
            Set status to
            <Select value={status} onChange={(e) => setStatus(e.target.value as "" | TicketStatus)} className="w-44 [&_select]:h-7 [&_select]:text-[13px]">
              <option value="">{ticket.status === "new" ? "Open (automatic)" : `Keep ${statusLabel[ticket.status]}`}</option>
              {statusOptions.map((s) => <option key={s} value={s}>{s === "resolved" ? "Resolve" : statusLabel[s]}</option>)}
            </Select>
          </label>
          <Button variant="primary" icon={Send} loading={busy} disabled={nothing} onClick={() => void send()} className="ml-auto">{label}</Button>
        </div>
        <p className="text-[12px] text-ink-400">Drop files here to attach them, up to 50 MiB each.</p>
      </div>
    </div>
  );
}
