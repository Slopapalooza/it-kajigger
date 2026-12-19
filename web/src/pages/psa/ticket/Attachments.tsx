// Ticket attachments: image thumbnails that open full size, download chips for everything else.
import { Download, ExternalLink, Globe, Lock, X } from "lucide-react";
import { useState } from "react";
import { Button, cx, Modal, Tooltip } from "@/components/ui";
import { fmtBytes, fmtDateTime } from "@/lib/format";
import { FileTypeIcon } from "../fileTypes";
import { fileUrl, isImage, type FileRecord } from "./types";

export function Lightbox({ file, onClose }: { file: FileRecord | null; onClose: () => void }) {
  return (
    <Modal
      open={!!file}
      onClose={onClose}
      size="xl"
      title={file?.name ?? ""}
      description={file ? `${fmtBytes(file.size)} · uploaded ${fmtDateTime(file.created_at)}${file.uploaded_by_name ? ` by ${file.uploaded_by_name}` : ""}` : undefined}
      footer={file && (
        <>
          <a href={fileUrl(file.id)} target="_blank" rel="noreferrer"><Button icon={ExternalLink}>Open in new tab</Button></a>
          <a href={fileUrl(file.id, true)}><Button variant="primary" icon={Download}>Download</Button></a>
        </>
      )}
    >
      {file && (
        <div className="flex justify-center rounded-lg bg-ink-50 p-2">
          <img src={fileUrl(file.id)} alt={file.name} className="max-h-[62vh] max-w-full rounded object-contain" />
        </div>
      )}
    </Modal>
  );
}

/**
 * Who sees a ticket attachment. Internal files show a lock; with onToggle, a technician switches between internal and
 * shown in the client portal.
 */
function Visibility({ file, onToggle, overlay }: { file: FileRecord; onToggle?: (f: FileRecord) => void; overlay?: boolean }) {
  if (!file.internal && !onToggle) return null;
  const tip = file.internal
    ? `Internal: only technicians see this file.${onToggle ? " Click to show it in the client portal." : ""}`
    : "Shown in the client portal. Click to make it internal.";
  const Icon = file.internal ? Lock : Globe;
  const look = cx(
    "flex size-5 shrink-0 items-center justify-center rounded",
    file.internal ? "bg-amber-100 text-amber-800" : "text-ink-400",
    overlay && (file.internal ? "shadow" : "hidden bg-white shadow group-hover:flex"),
    onToggle && "hover:bg-amber-200 hover:text-amber-950",
  );
  return (
    <Tooltip content={tip}>
      {onToggle ? (
        <button type="button" aria-label={`${file.name}: ${tip}`} onClick={() => onToggle(file)} className={look}><Icon className="size-3" /></button>
      ) : (
        <span role="img" aria-label={`${file.name}: ${tip}`} className={look}><Icon className="size-3" /></span>
      )}
    </Tooltip>
  );
}

export function AttachmentList({ files, onDelete, onToggleInternal, compact }: {
  files: FileRecord[]; onDelete?: (f: FileRecord) => void; onToggleInternal?: (f: FileRecord) => void; compact?: boolean;
}) {
  const [viewing, setViewing] = useState<FileRecord | null>(null);
  const images = files.filter(isImage);
  const others = files.filter((f) => !isImage(f));
  if (!files.length) return null;
  return (
    <div className="space-y-2">
      {images.length > 0 && (
        <div className="flex flex-wrap gap-2">
          {images.map((f) => (
            <div key={f.id} className="group relative">
              <Tooltip content={`${f.name} · ${fmtBytes(f.size)}`}>
                <button
                  type="button"
                  onClick={() => setViewing(f)}
                  aria-label={`View ${f.name} full size`}
                  className="block overflow-hidden rounded-lg border border-ink-200 bg-ink-50 transition-shadow hover:border-brand-400 hover:shadow-md"
                >
                  <img src={fileUrl(f.id)} alt={f.name} loading="lazy" className={cx("w-auto max-w-56 object-cover", compact ? "h-16" : "h-28")} />
                </button>
              </Tooltip>
              <div className="absolute bottom-1 left-1"><Visibility file={f} onToggle={onToggleInternal} overlay /></div>
              {onDelete && (
                <button
                  type="button"
                  aria-label={`Delete ${f.name}`}
                  onClick={() => onDelete(f)}
                  className="absolute -top-1.5 -right-1.5 hidden size-5 items-center justify-center rounded-full bg-ink-800 text-white shadow group-hover:flex hover:bg-red-600"
                >
                  <X className="size-3" />
                </button>
              )}
            </div>
          ))}
        </div>
      )}
      {others.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {others.map((f) => (
            <span key={f.id} className="inline-flex max-w-full items-center gap-1.5 rounded-md border border-ink-200 bg-white py-1 pr-1 pl-2 text-[12.5px] shadow-sm">
              <Visibility file={f} onToggle={onToggleInternal} />
              <FileTypeIcon file={f} />
              <a href={fileUrl(f.id, true)} className="min-w-0 truncate font-medium text-ink-800 hover:text-brand-700" title={`Download ${f.name}`}>{f.name}</a>
              <span className="shrink-0 text-ink-400">{fmtBytes(f.size)}</span>
              <a href={fileUrl(f.id, true)} aria-label={`Download ${f.name}`} className="flex size-5 shrink-0 items-center justify-center rounded text-ink-400 hover:bg-ink-100 hover:text-ink-800">
                <Download className="size-3.5" />
              </a>
              {onDelete && (
                <button type="button" aria-label={`Delete ${f.name}`} onClick={() => onDelete(f)} className="flex size-5 shrink-0 items-center justify-center rounded text-ink-400 hover:bg-red-50 hover:text-red-600">
                  <X className="size-3.5" />
                </button>
              )}
            </span>
          ))}
        </div>
      )}
      <Lightbox file={viewing} onClose={() => setViewing(null)} />
    </div>
  );
}
