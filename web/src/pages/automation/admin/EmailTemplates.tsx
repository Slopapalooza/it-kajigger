// Email templates: the subject and body of every email IT-Kajigger sends, with a live preview. Administrators only.
// Templates are plain text with {{placeholders}}; the server renders them and builds the branded HTML version.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, ChevronRight, Mails, RotateCcw } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link, useParams } from "react-router";
import { Badge, Button, Card, ErrorNote, Field, Input, Loading, PageHeader, Spinner, Textarea, useDebounced, useFeedback } from "@/components/ui";
import { api, errorMessage, noPage, type List } from "@/lib/api";
import { timeAgo } from "@/lib/format";
import { useMode, useScope } from "@/lib/scope";
import { AdminOnly, useUnsavedGuard } from "../shared";

type Row = { key: string; name: string; group: string; description: string; customized: boolean; updated_at: string | null; updated_by: string | null };
type Placeholder = { name: string; description: string; sample: string };
type Detail = Row & {
  subject: string; body: string; default_subject: string; default_body: string; placeholders: Placeholder[]; company_placeholders: Placeholder[];
  required: string[]; reply_marker: boolean; ticket_tag: boolean; max_subject: number; max_body: number;
};
type Preview = { subject: string; text: string; html: string | null };

function ListPage() {
  const scope = useScope();
  const { data, error, isLoading } = useQuery({ queryKey: ["email-templates"], queryFn: () => api.get<List<Row>>("/email-templates") });
  const { single } = useMode();
  const groups = new Map<string, Row[]>();
  for (const r of data?.items ?? []) {
    if (single && r.group === "Billing") continue; // no invoices or quotes in single company mode
    const group = single ? r.group.replace("to clients", "to requesters").replace("Client portal", "Self-service portal") : r.group;
    groups.set(group, [...(groups.get(group) ?? []), r]);
  }
  return (
    <>
      <PageHeader icon={Mails} title="Email templates" />
      {error ? <ErrorNote error={error} /> : isLoading ? <Loading /> : (
        <div className="grid items-start gap-4 lg:grid-cols-2">
          {[...groups].map(([group, rows]) => (
            <Card key={group} title={group} pad={false}>
              <ul className="divide-y divide-ink-100">
                {rows.map((r) => (
                  <li key={r.key}>
                    <Link to={scope.to(`/admin/email-templates/${r.key}`)} className="flex items-center gap-3 px-4 py-3 hover:bg-ink-50">
                      <span className="min-w-0 flex-1">
                        <span className="flex flex-wrap items-center gap-2">
                          <span className="font-medium text-ink-900">{r.name}</span>
                          {r.customized && <Badge tone="blue">Edited</Badge>}
                        </span>
                        <span className="mt-0.5 block text-[12.5px] text-ink-500">{r.description}</span>
                        {r.customized && r.updated_at && (
                          <span className="mt-0.5 block text-[12px] text-ink-400">Edited {timeAgo(r.updated_at)}{r.updated_by ? ` by ${r.updated_by}` : ""}</span>
                        )}
                      </span>
                      <ChevronRight className="size-4 shrink-0 text-ink-400" />
                    </Link>
                  </li>
                ))}
              </ul>
            </Card>
          ))}
        </div>
      )}
    </>
  );
}

function PlaceholderList({ title, items, onInsert }: { title: string; items: Placeholder[]; onInsert: (name: string) => void }) {
  return (
    <div>
      <div className="mb-1.5 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">{title}</div>
      <ul className="space-y-1">
        {items.map((p) => (
          <li key={p.name} className="flex flex-wrap items-baseline gap-x-2 text-[12.5px]">
            <button type="button" onClick={() => onInsert(p.name)} title="Insert at the cursor"
              className="rounded bg-ink-100 px-1.5 py-0.5 font-mono text-[12px] text-ink-800 hover:bg-brand-100 hover:text-brand-800">
              {`{{${p.name}}}`}
            </button>
            <span className="min-w-0 text-ink-600">{p.description}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function EditorPage({ templateKey }: { templateKey: string }) {
  const scope = useScope();
  const qc = useQueryClient();
  const { toast, confirm } = useFeedback();
  const { data, error, isLoading } = useQuery({ queryKey: ["email-templates", templateKey], queryFn: () => api.get<Detail>(`/email-templates/${templateKey}`) });
  const [subject, setSubject] = useState("");
  const [body, setBody] = useState("");
  const [busy, setBusy] = useState<"save" | "reset" | null>(null);
  const [saveError, setSaveError] = useState<unknown>(null);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [previewError, setPreviewError] = useState<unknown>(null);
  const [previewing, setPreviewing] = useState(false);
  const subjectRef = useRef<HTMLInputElement>(null);
  const bodyRef = useRef<HTMLTextAreaElement>(null);
  const lastField = useRef<"subject" | "body">("body");

  // Load the saved template into the form on first load and after a save or reset. A background refetch (a reconnect,
  // for example) replaces it only while there are no unsaved edits, so it never wipes what is being typed.
  const loaded = useRef<{ subject: string; body: string } | null>(null);
  useEffect(() => {
    if (!data) return;
    const prev = loaded.current;
    if (!prev || (subject === prev.subject && body === prev.body)) {
      setSubject(data.subject);
      setBody(data.body);
    }
    loaded.current = { subject: data.subject, body: data.body };
  }, [data]); // eslint-disable-line react-hooks/exhaustive-deps
  const dirty = !!data && (subject !== data.subject || body !== data.body);
  useUnsavedGuard(dirty);

  const draft = useDebounced(JSON.stringify({ subject, body }), 400);
  useEffect(() => {
    const next = JSON.parse(draft) as { subject: string; body: string };
    if (!data || (next.subject === "" && next.body === "")) return; // not loaded into the form yet
    const ctl = new AbortController();
    setPreviewing(true);
    api<Preview>(`/email-templates/${templateKey}/preview`, { method: "POST", body: next, signal: ctl.signal })
      .then((p) => { setPreview(p); setPreviewError(null); })
      .catch((err) => { if (!ctl.signal.aborted) setPreviewError(err); })
      .finally(() => { if (!ctl.signal.aborted) setPreviewing(false); });
    return () => ctl.abort();
  }, [draft, templateKey, data]);

  if (noPage(error, data)) return <ErrorNote error={error} />;
  if (isLoading || !data) return <Loading />;

  const insert = (name: string) => {
    const tag = `{{${name}}}`;
    const isSubject = lastField.current === "subject";
    const el = isSubject ? subjectRef.current : bodyRef.current;
    const value = isSubject ? subject : body;
    const start = el?.selectionStart ?? value.length;
    const end = el?.selectionEnd ?? value.length;
    const next = value.slice(0, start) + tag + value.slice(end);
    if (isSubject) setSubject(next);
    else setBody(next);
    requestAnimationFrame(() => {
      el?.focus();
      el?.setSelectionRange(start + tag.length, start + tag.length);
    });
  };
  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy("save");
    setSaveError(null);
    try {
      const next = await api.put<Detail>(`/email-templates/${templateKey}`, { subject, body });
      loaded.current = null; // take the server's version, edited or not
      qc.setQueryData(["email-templates", templateKey], next);
      void qc.invalidateQueries({ queryKey: ["email-templates"], exact: true });
      toast(next.customized ? "Template saved" : "Template saved; it matches the default");
    } catch (err) {
      setSaveError(new Error(errorMessage(err)));
    } finally {
      setBusy(null);
    }
  };
  const reset = async () => {
    if (!(await confirm({ title: "Reset to the default?", message: `The ${data.name} email goes back to the built-in wording. Your edited version is deleted.`, confirmLabel: "Reset", danger: true }))) return;
    setBusy("reset");
    setSaveError(null);
    try {
      const next = await api.del<Detail>(`/email-templates/${templateKey}`);
      loaded.current = null; // take the server's version, edited or not
      qc.setQueryData(["email-templates", templateKey], next);
      void qc.invalidateQueries({ queryKey: ["email-templates"], exact: true });
      toast("Template reset to the default");
    } catch (err) {
      setSaveError(new Error(errorMessage(err)));
    } finally {
      setBusy(null);
    }
  };

  return (
    <>
      <Link to={scope.to("/admin/email-templates")} className="mb-2 inline-flex items-center gap-1 text-[13px] text-ink-500 hover:text-ink-800">
        <ArrowLeft className="size-3.5" />Email templates
      </Link>
      <PageHeader icon={Mails} title={data.name} subtitle={data.description}
        actions={data.customized ? <Badge tone="blue">Edited</Badge> : <Badge>Default</Badge>} />
      <div className="grid items-start gap-4 xl:grid-cols-2">
        <div className="min-w-0 space-y-4">
          <Card title="Template">
            <form onSubmit={save} className="space-y-3.5">
              <Field label="Subject">
                <Input ref={subjectRef} value={subject} maxLength={data.max_subject} className="font-mono text-[13px]"
                  onFocus={() => (lastField.current = "subject")} onChange={(e) => setSubject(e.target.value)} />
              </Field>
              <Field label="Body">
                <Textarea ref={bodyRef} value={body} rows={14} maxLength={data.max_body} className="font-mono text-[13px] leading-relaxed"
                  onFocus={() => (lastField.current = "body")} onChange={(e) => setBody(e.target.value)} />
              </Field>
              {(data.reply_marker || data.ticket_tag) && (
                <ul className="list-disc space-y-0.5 pl-5 text-xs text-ink-500">
                  {data.reply_marker && <li>The reply line (##- Reply above this line -##) is always added above the body, so replies can be told apart from the quoted email.</li>}
                  {data.ticket_tag && <li>If the subject leaves out {"{{ticket_tag}}"}, it is added at the start, so replies reach the ticket.</li>}
                </ul>
              )}
              <ErrorNote error={saveError} />
              <div className="flex flex-wrap items-center justify-end gap-2 border-t border-ink-100 pt-3.5">
                {data.customized && <Button icon={RotateCcw} loading={busy === "reset"} disabled={!!busy} onClick={() => void reset()} className="mr-auto">Reset to default</Button>}
                {dirty && <Button disabled={!!busy} onClick={() => { setSubject(data.subject); setBody(data.body); setSaveError(null); }}>Discard</Button>}
                <Button variant="primary" type="submit" loading={busy === "save"} disabled={!dirty || !!busy}>Save template</Button>
              </div>
            </form>
          </Card>
          <Card title="Placeholders">
            <div className="space-y-4">
              <PlaceholderList title="This email" items={data.placeholders} onInsert={insert} />
              <PlaceholderList title="Your company" items={data.company_placeholders} onInsert={insert} />
              <p className="text-xs leading-relaxed text-ink-500">
                <code className="font-mono">{"{{#name}}…{{/name}}"}</code> shows the text inside only when the placeholder has a value;{" "}
                <code className="font-mono">{"{{^name}}…{{/name}}"}</code> only when it is empty.
                {data.required.length > 0 && <> This email must keep {data.required.map((r) => `{{${r}}}`).join(", ")}.</>}
              </p>
            </div>
          </Card>
        </div>
        <Card title={<span className="flex items-center gap-2">Preview with sample data{previewing && <Spinner className="size-3.5" />}</span>} className="min-w-0 xl:sticky xl:top-4">
          {previewError ? <ErrorNote error={previewError} /> : !preview ? <Loading /> : (
            <div className="space-y-3">
              <div className="rounded-md border border-ink-200 bg-ink-50 px-3 py-2 text-[13px]">
                <span className="text-ink-500">Subject: </span><span className="font-medium break-words text-ink-900">{preview.subject}</span>
              </div>
              {preview.html ? (
                <iframe title="Email preview" sandbox="" srcDoc={preview.html} className="h-[520px] w-full rounded-md border border-ink-200 bg-white" />
              ) : (
                <pre className="max-h-[520px] overflow-auto rounded-md border border-ink-200 bg-white p-3 font-sans text-[13px] leading-relaxed break-words whitespace-pre-wrap text-ink-800">{preview.text}</pre>
              )}
              <p className="text-xs text-ink-500">
                {preview.html ? "Sent as HTML with your logo, and as plain text for mail apps that prefer it." : (
                  <>Sent as plain text. Upload a logo under <Link to={scope.to("/admin/settings")} className="font-medium text-brand-700 hover:underline">Settings › Company</Link> to send it with your logo.</>
                )}
              </p>
            </div>
          )}
        </Card>
      </div>
    </>
  );
}

function EditorRoute() {
  const { key = "" } = useParams();
  return <EditorPage key={key} templateKey={key} />;
}

export function EmailTemplatesList() {
  return <AdminOnly><ListPage /></AdminOnly>;
}

export function EmailTemplateEditor() {
  return <AdminOnly><EditorRoute /></AdminOnly>;
}
