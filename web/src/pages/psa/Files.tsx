// File browser: folders, upload with progress (button or drag and drop), inline preview, rename, move, delete.
import { useQuery } from "@tanstack/react-query";
import { CheckCircle2, Download, ExternalLink, Eye, Files as FilesIcon, FolderInput, Pencil, Trash2, Upload, X, XCircle } from "lucide-react";
import { useEffect, useRef, useState, type DragEvent, type FormEvent } from "react";
import { Link } from "react-router";
import { DataTable, useList, type Column } from "@/components/table";
import { Button, cx, DL, Drawer, EmptyState, ErrorNote, Field, Input, Loading, Modal, PageHeader, Spinner, useFeedback } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, errorMessage } from "@/lib/api";
import { fmtBytes, fmtDateTime, plural } from "@/lib/format";
import { useCanEdit, useInvalidate, useScope } from "@/lib/scope";
import { clientColumn, CopyButton, dash, hideBelow1400, hideBelow1536, RowMenu, Section, ShortAgo, useParamState, useRecord, hideBelowXl, phoneHidden } from "./common";
import { FileTypeIcon, fileTypeLabel, MAX_UPLOAD_BYTES, previewKind } from "./fileTypes";
import { FolderSelect, FolderTree, type FolderSel } from "./FolderTree";
import { fileUrl, type FileRecord } from "./ticket/types";

// ---------------------------------------------------------------- upload with progress

type UploadItem = { key: number; name: string; size: number; progress: number; status: "uploading" | "done" | "error"; error?: string; abort?: () => void };

/**
 * Multipart upload with progress events. `api.upload` uses fetch, which cannot report upload progress,
 * so this goes through XMLHttpRequest with the same CSRF header and error shape.
 */
function uploadWithProgress(form: FormData, onProgress: (fraction: number) => void): { promise: Promise<FileRecord>; abort: () => void } {
  const xhr = new XMLHttpRequest();
  const promise = new Promise<FileRecord>((resolve, reject) => {
    xhr.open("POST", "/api/v1/files");
    xhr.setRequestHeader("X-Requested-With", "kajigger");
    xhr.setRequestHeader("Accept", "application/json");
    xhr.upload.onprogress = (e) => e.lengthComputable && onProgress(e.loaded / e.total);
    xhr.onerror = () => reject(new Error("Cannot reach the server. Check your connection and try again."));
    xhr.onabort = () => reject(new Error("Upload canceled."));
    xhr.onload = () => {
      let data: any = null;
      try {
        data = JSON.parse(xhr.responseText);
      } catch { /* not JSON */ }
      if (xhr.status >= 200 && xhr.status < 300 && data) return resolve(data as FileRecord);
      if (xhr.status === 401) window.dispatchEvent(new Event("kj:unauthorized"));
      reject(new Error(xhr.status === 413 ? "The file is larger than the 50 MiB upload limit." : (data?.error ?? `Upload failed (${xhr.status})`)));
    };
    xhr.send(form);
  });
  return { promise, abort: () => xhr.abort() };
}

function UploadQueue({ items, onClear }: { items: UploadItem[]; onClear: () => void }) {
  if (!items.length) return null;
  const active = items.filter((i) => i.status === "uploading").length;
  return (
    <div className="mb-3 rounded-xl border border-ink-200 bg-white shadow-card" aria-live="polite">
      <div className="flex items-center justify-between gap-2 border-b border-ink-100 px-3.5 py-2">
        <span className="text-[13px] font-medium text-ink-800">{active ? `Uploading ${plural(active, "file")}…` : "Uploads finished"}</span>
        {!active && <Button size="sm" variant="ghost" onClick={onClear}>Dismiss</Button>}
      </div>
      <ul className="divide-y divide-ink-100">
        {items.map((u) => (
          <li key={u.key} className="flex items-center gap-3 px-3.5 py-2 text-[13px]">
            {u.status === "done" ? <CheckCircle2 className="size-4 shrink-0 text-emerald-500" /> : u.status === "error" ? <XCircle className="size-4 shrink-0 text-red-500" /> : <Spinner className="size-4 shrink-0" />}
            <span className="min-w-0 flex-1">
              <span className="flex items-baseline gap-2"><span className="truncate font-medium text-ink-900">{u.name}</span><span className="shrink-0 text-ink-400">{fmtBytes(u.size)}</span></span>
              {u.status === "error" ? <span className="text-red-600">{u.error}</span> : (
                <span className="mt-1 block h-1.5 overflow-hidden rounded-full bg-ink-100">
                  <span className={cx("block h-full rounded-full transition-[width]", u.status === "done" ? "bg-emerald-500" : "bg-brand-500")} style={{ width: `${Math.round(u.progress * 100)}%` }} />
                </span>
              )}
            </span>
            <span className="w-10 shrink-0 text-right text-ink-500 tabular-nums">{u.status === "error" ? "" : `${Math.round(u.progress * 100)}%`}</span>
            {u.status === "uploading" && u.abort && (
              <button type="button" aria-label={`Cancel upload of ${u.name}`} onClick={u.abort} className="flex size-6 items-center justify-center rounded text-ink-400 hover:bg-ink-100 hover:text-ink-800"><X className="size-4" /></button>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}

// ---------------------------------------------------------------- preview drawer

function TextPreview({ file }: { file: FileRecord }) {
  const LIMIT = 200_000;
  const { data, error, isLoading } = useQuery({
    queryKey: ["file-text", file.id, file.sha256],
    queryFn: async () => {
      const res = await fetch(fileUrl(file.id), { credentials: "same-origin", headers: { Range: `bytes=0-${LIMIT - 1}` } });
      if (!res.ok) throw new Error(`Could not load the file (${res.status}).`);
      return res.text();
    },
  });
  if (isLoading) return <Loading />;
  if (error) return <ErrorNote error={error} />;
  return (
    <>
      <pre className="max-h-[60vh] overflow-auto rounded-lg border border-ink-200 bg-ink-50 p-3 font-mono text-[12.5px] leading-relaxed whitespace-pre-wrap text-ink-800">{data}</pre>
      {file.size > LIMIT && <p className="mt-1.5 text-[12px] text-ink-500">Showing the first {fmtBytes(LIMIT, 0)}. Download the file to see all of it.</p>}
    </>
  );
}

/**
 * PDF preview. The server answers file downloads with `X-Frame-Options: DENY`, so the download URL cannot be
 * framed directly; the bytes are fetched and shown from a local blob URL instead.
 */
function PdfPreview({ file }: { file: FileRecord }) {
  const [url, setUrl] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    let stale = false;
    let objectUrl: string | null = null;
    setUrl(null);
    setError(null);
    fetch(fileUrl(file.id), { credentials: "same-origin" })
      .then((res) => {
        if (!res.ok) throw new Error(`Could not load the file (${res.status}).`);
        return res.blob();
      })
      .then((blob) => {
        if (stale) return;
        objectUrl = URL.createObjectURL(new Blob([blob], { type: "application/pdf" }));
        setUrl(objectUrl);
      })
      .catch((e) => { if (!stale) setError(e); });
    return () => {
      stale = true;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [file.id, file.sha256]);
  if (error) return <ErrorNote error={error} />;
  if (!url) return <Loading label="Loading preview" />;
  return <iframe src={url} title={file.name} className="h-[62vh] w-full rounded-lg border border-ink-200 bg-ink-50" />;
}

function FileDrawer({ id, onClose, onRename, onMove, onDelete }: { id: string | null; onClose: () => void; onRename: (f: FileRecord) => void; onMove: (f: FileRecord) => void; onDelete: (f: FileRecord) => void }) {
  const canWrite = useCanEdit(["docs.edit", "tickets.edit"]);
  const { data: f, error, isLoading } = useRecord<FileRecord>("/files", id);
  const kind = f ? previewKind(f) : null;
  return (
    <Drawer
      open={!!id}
      onClose={onClose}
      width="max-w-3xl"
      title={<span className="inline-flex items-center gap-2">{f && <FileTypeIcon file={f} />}{f?.name ?? "File"}</span>}
      subtitle={f && `${fmtBytes(f.size)} · ${f.mime}`}
      footer={f && (
        <>
          {canWrite && (
            <div className="mr-auto flex gap-2">
              <Button icon={Pencil} onClick={() => onRename(f)}>Rename</Button>
              <Button icon={FolderInput} onClick={() => onMove(f)}>Move</Button>
              <Button icon={Trash2} onClick={() => onDelete(f)}>Delete</Button>
            </div>
          )}
          {kind && <a href={fileUrl(f.id)} target="_blank" rel="noreferrer"><Button icon={ExternalLink}>Open in new tab</Button></a>}
          <a href={fileUrl(f.id, true)}><Button variant="primary" icon={Download}>Download</Button></a>
        </>
      )}
    >
      {isLoading ? <Loading /> : error || !f ? <ErrorNote error={error ?? new Error("File not found.")} /> : (
        <>
          {kind === "image" ? (
            <div className="flex justify-center rounded-lg border border-ink-200 bg-ink-50 p-2"><img src={fileUrl(f.id)} alt={f.name} className="max-h-[60vh] max-w-full rounded object-contain" /></div>
          ) : kind === "pdf" ? (
            <PdfPreview file={f} />
          ) : kind === "text" ? (
            <TextPreview file={f} />
          ) : (
            <div className="flex flex-col items-center rounded-lg border border-dashed border-ink-200 px-6 py-10 text-center">
              <FileTypeIcon file={f} className="mb-2 size-8" />
              <p className="font-medium text-ink-800">No inline preview for this file type</p>
              <p className="mt-1 text-[13px] text-ink-500">Images, PDFs, and plain text open here. Download the file to view it.</p>
            </div>
          )}
          <Section title="Details" className="mt-5">
            <DL cols={2} items={[
              ["Size", `${fmtBytes(f.size)} (${f.size.toLocaleString()} bytes)`],
              ["Type", f.mime],
              ["Uploaded", fmtDateTime(f.created_at)],
              ["Uploaded by", f.uploaded_by_name],
              ["Folder", f.folder_name ?? "Unfiled"],
              ["Client", f.client_id ? <Link to={`/c/${f.client_id}`} className="text-brand-700 hover:underline">{f.client_name}</Link> : "Not tied to a client"],
            ]} />
            {f.description && <p className="mt-3 text-[13px] whitespace-pre-wrap text-ink-700">{f.description}</p>}
            <div className="mt-3 flex items-center gap-2 text-[12px] text-ink-500">
              <span className="shrink-0">SHA-256</span>
              <code className="min-w-0 truncate rounded bg-ink-100 px-1.5 py-0.5 font-mono text-ink-700">{f.sha256}</code>
              <CopyButton text={f.sha256} label="Copy SHA-256" iconOnly />
            </div>
          </Section>
        </>
      )}
    </Drawer>
  );
}

// ---------------------------------------------------------------- rename and move

function RenameDialog({ file, onClose, onSaved }: { file: FileRecord | null; onClose: () => void; onSaved: () => void }) {
  const { toast } = useFeedback();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (file) { setName(file.name); setDescription(file.description ?? ""); setError(null); }
  }, [file]);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!file) return;
    if (!name.trim()) return setError(new Error("Enter a file name."));
    setBusy(true);
    setError(null);
    try {
      await api.patch(`/files/${file.id}`, { name: name.trim(), description: description.trim() || null });
      toast("File saved");
      onSaved();
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={!!file} onClose={onClose} size="sm" title="Rename file" footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" type="submit" form="file-rename-form" loading={busy}>Save</Button></>}>
      <form id="file-rename-form" onSubmit={submit} className="space-y-3">
        <Field label="Name" required hint="Keep the extension so the file opens with the right app."><Input value={name} onChange={(e) => setName(e.target.value)} required autoFocus maxLength={255} /></Field>
        <Field label="Description"><Input value={description} onChange={(e) => setDescription(e.target.value)} placeholder="What this file is" /></Field>
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

function MoveDialog({ file, onClose, onSaved }: { file: FileRecord | null; onClose: () => void; onSaved: () => void }) {
  const { toast } = useFeedback();
  const [folderId, setFolderId] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (file) { setFolderId(file.folder_id); setError(null); }
  }, [file]);
  const move = async () => {
    if (!file) return;
    setBusy(true);
    setError(null);
    try {
      await api.patch(`/files/${file.id}`, { folder_id: folderId });
      toast(folderId ? "File moved" : "File moved out of its folder");
      onSaved();
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={!!file} onClose={onClose} size="sm" title={`Move ${file?.name ?? "file"}`} footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} disabled={folderId === (file?.folder_id ?? null)} onClick={() => void move()}>Move</Button></>}>
      <div className="space-y-3">
        <Field label="Folder">{file && <FolderSelect kind="file" clientId={file.client_id} value={folderId} onChange={setFolderId} placeholder="Unfiled" />}</Field>
        <ErrorNote error={error} />
      </div>
    </Modal>
  );
}

// ---------------------------------------------------------------- page

export default function Files() {
  const scope = useScope();
  const canWrite = useCanEdit(["docs.edit", "tickets.edit"]);
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const [folder, setFolder] = useState<FolderSel>("all");
  const [openId, setOpenId] = useParamState("open");
  const [uploads, setUploads] = useState<UploadItem[]>([]);
  const [dragging, setDragging] = useState(false);
  const [renaming, setRenaming] = useState<FileRecord | null>(null);
  const [moving, setMoving] = useState<FileRecord | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const nextKey = useRef(1);
  const dragDepth = useRef(0);

  // Ticket attachments live on their tickets; the browser shows standalone files only.
  const list = useList<FileRecord>("/files", { ...scope.query, entity_type: "none", folder_id: folder === "all" ? undefined : folder }, { sort: "-created_at" });
  const reload = () => invalidate("list", "folders", "record");

  const patchUpload = (key: number, patch: Partial<UploadItem>) => setUploads((cur) => cur.map((u) => (u.key === key ? { ...u, ...patch } : u)));
  const startUploads = (files: File[]) => {
    for (const file of files) {
      const key = nextKey.current++;
      if (file.size > MAX_UPLOAD_BYTES) {
        setUploads((cur) => [...cur, { key, name: file.name, size: file.size, progress: 0, status: "error", error: "Larger than the 50 MiB upload limit." }]);
        continue;
      }
      if (file.size === 0) {
        setUploads((cur) => [...cur, { key, name: file.name, size: 0, progress: 0, status: "error", error: "The file is empty." }]);
        continue;
      }
      const form = new FormData();
      form.append("file", file);
      if (scope.clientId) form.append("client_id", String(scope.clientId));
      if (typeof folder === "number") form.append("folder_id", String(folder));
      const { promise, abort } = uploadWithProgress(form, (p) => patchUpload(key, { progress: p }));
      setUploads((cur) => [...cur, { key, name: file.name, size: file.size, progress: 0, status: "uploading", abort }]);
      promise.then(
        () => { patchUpload(key, { status: "done", progress: 1, abort: undefined }); reload(); },
        (e: Error) => patchUpload(key, { status: "error", error: e.message, abort: undefined }),
      );
    }
  };

  const onDrop = (e: DragEvent) => {
    e.preventDefault();
    dragDepth.current = 0;
    setDragging(false);
    if (canWrite && e.dataTransfer.files.length) startUploads([...e.dataTransfer.files]);
  };
  const hasFiles = (e: DragEvent) => [...e.dataTransfer.types].includes("Files");

  const remove = async (f: FileRecord) => {
    if (!(await confirm({ title: `Delete ${f.name}?`, message: "The file is deleted for good. This cannot be undone.", confirmLabel: "Delete file", danger: true }))) return;
    try {
      await api.del(`/files/${f.id}`);
      toast("File deleted");
      if (String(f.id) === openId) setOpenId(null);
      reload();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  const columns: Column<FileRecord>[] = [
    {
      key: "name", header: "Name", sort: true, className: "w-full max-w-0 min-w-[220px] max-xl:min-w-[150px] max-sm:min-w-0",
      cell: (f) => (
        <div className="flex min-w-0 items-start gap-2.5">
          <FileTypeIcon file={f} className="mt-0.5" />
          <div className="min-w-0">
            <div className="truncate font-medium text-ink-900">{f.name}</div>
            {f.description && <div className="truncate text-[12px] text-ink-500">{f.description}</div>}
          </div>
        </div>
      ),
    },
    ...clientColumn<FileRecord>(scope, true),
    { key: "mime", header: "Type", sort: true, className: hideBelow1400, cell: (f) => <span className="text-[12.5px] text-ink-600">{fileTypeLabel(f)}</span> },
    { key: "size", header: "Size", sort: true, className: scope.clientId ? `text-right ${phoneHidden}` : `text-right ${hideBelowXl}`, cell: (f) => <span className="whitespace-nowrap tabular-nums">{fmtBytes(f.size)}</span> },
    { key: "folder_name", header: "Folder", className: hideBelow1536, cell: (f) => (f.folder_name ? <span className="whitespace-nowrap">{f.folder_name}</span> : <span className="text-ink-400">Unfiled</span>) },
    { key: "uploaded_by_name", header: "Uploaded by", sort: true, className: scope.clientId ? hideBelowXl : hideBelow1400, cell: (f) => (f.uploaded_by_name ? <span className="whitespace-nowrap">{f.uploaded_by_name}</span> : dash) },
    { key: "created_at", header: "Date", sort: true, className: phoneHidden, cell: (f) => <ShortAgo ts={f.created_at} className="text-[12.5px] text-ink-700" /> },
    {
      key: "actions", header: "", className: "w-20 text-right",
      cell: (f) => (
        <div className="flex items-center justify-end gap-0.5">
          <a href={fileUrl(f.id, true)} aria-label={`Download ${f.name}`} title="Download" className="flex size-7 items-center justify-center rounded-md text-ink-600 hover:bg-ink-100 hover:text-ink-900"><Download className="size-3.5" /></a>
          <RowMenu
            label={f.name}
            items={[
              { label: previewKind(f) ? "Preview" : "Details", icon: Eye, onSelect: () => setOpenId(f.id) },
              ...(canWrite ? [
                { label: "Rename", icon: Pencil, onSelect: () => setRenaming(f) },
                { label: "Move to folder", icon: FolderInput, onSelect: () => setMoving(f) },
                "separator" as const,
                { label: "Delete", icon: Trash2, danger: true, onSelect: () => void remove(f) },
              ] : []),
            ]}
          />
        </div>
      ),
    },
  ];

  const uploadButton = canWrite && <Button variant="primary" icon={Upload} onClick={() => input.current?.click()}>Upload files</Button>;
  const target = typeof folder === "number" ? "the selected folder" : scope.clientId ? "this client's files" : "the shared files (not tied to a client)";

  return (
    <div
      onDragEnter={(e) => { if (canWrite && hasFiles(e)) { dragDepth.current++; setDragging(true); } }}
      onDragOver={(e) => { if (canWrite && hasFiles(e)) e.preventDefault(); }}
      onDragLeave={() => { if (dragDepth.current > 0 && --dragDepth.current === 0) setDragging(false); }}
      onDrop={onDrop}
      className="relative"
    >
      <PageHeader
        icon={FilesIcon}
        title="Files"
        subtitle={<><ScopeNote /><span>{plural(list.total, "file")}</span>{canWrite && <span className="text-ink-400">Drop files here to upload (up to 50 MiB each)</span>}</>}
        actions={uploadButton}
      />
      <input ref={input} type="file" multiple className="hidden" onChange={(e) => { if (e.target.files) startUploads([...e.target.files]); e.target.value = ""; }} />
      <div className="grid items-start gap-4 lg:grid-cols-[250px_minmax(0,1fr)]">
        <FolderTree
          kind="file"
          query={scope.clientId ? { client_id: scope.clientId } : { global: 1 }}
          value={folder}
          onChange={setFolder}
          clientId={scope.clientId ?? null}
          canWrite={canWrite}
          allLabel="All files"
          itemNoun="files"
        />
        <div className="min-w-0">
          <UploadQueue items={uploads} onClear={() => setUploads([])} />
          <DataTable
            columns={columns}
            list={list}
            onRowClick={(f) => setOpenId(f.id)}
            searchPlaceholder="Search files…"
            empty={
              <EmptyState icon={FilesIcon} title={list.q ? "No files match" : folder === "all" ? "No files yet" : "This folder is empty"} action={!list.q ? uploadButton || undefined : undefined}>
                {list.q ? "Try a different search." : canWrite ? `Upload with the button or drop files here. They go to ${target}. The limit is 50 MiB per file.` : undefined}
              </EmptyState>
            }
          />
        </div>
      </div>
      {dragging && (
        <div className="pointer-events-none absolute inset-0 z-30 flex items-center justify-center rounded-xl border-2 border-dashed border-brand-400 bg-brand-50/85">
          <div className="text-center">
            <Upload className="mx-auto mb-2 size-8 text-brand-600" />
            <p className="text-base font-semibold text-brand-800">Drop to upload to {target}</p>
            <p className="text-[13px] text-brand-700">Up to 50 MiB per file</p>
          </div>
        </div>
      )}
      <FileDrawer id={openId} onClose={() => setOpenId(null)} onRename={setRenaming} onMove={setMoving} onDelete={(f) => void remove(f)} />
      <RenameDialog file={renaming} onClose={() => setRenaming(null)} onSaved={reload} />
      <MoveDialog file={moving} onClose={() => setMoving(null)} onSaved={reload} />
    </div>
  );
}
