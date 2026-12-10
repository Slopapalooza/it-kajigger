// File type helpers shared by ticket attachments and the file browser.
import { File, FileArchive, FileCode, FileImage, FileSpreadsheet, FileText, FileType, Film, Music, type LucideIcon } from "lucide-react";
import { cx } from "@/components/ui";
import { isImage, type FileRecord } from "./ticket/types";

type Named = Pick<FileRecord, "mime" | "name">;

const ext = (name: string) => (name.includes(".") ? name.split(".").pop()!.toLowerCase() : "");
const ACTIVE = /\.(svg|html?|xhtml|xml|js|mjs)$/i;

/** What the browser can show inline from the download URL (the server only serves these types inline). */
export function previewKind(f: Named): "image" | "pdf" | "text" | null {
  if (ACTIVE.test(f.name)) return null;
  const mime = (f.mime ?? "").split(";")[0]!.trim();
  if (isImage(f)) return "image";
  if (mime === "application/pdf") return "pdf";
  if (mime === "text/plain") return "text";
  return null;
}

export function fileIcon(f: Named): [LucideIcon, string] {
  const mime = f.mime ?? "";
  const e = ext(f.name);
  if (mime.startsWith("image/")) return [FileImage, "text-violet-500"];
  if (mime === "application/pdf") return [FileType, "text-red-500"];
  if (mime.startsWith("video/")) return [Film, "text-sky-500"];
  if (mime.startsWith("audio/")) return [Music, "text-sky-500"];
  if (["zip", "7z", "rar", "gz", "tar", "cab", "iso", "msi"].includes(e) || /zip|compressed|x-tar/.test(mime)) return [FileArchive, "text-amber-600"];
  if (["xls", "xlsx", "csv", "ods"].includes(e)) return [FileSpreadsheet, "text-emerald-600"];
  if (["ps1", "bat", "cmd", "sh", "py", "json", "yaml", "yml", "xml", "html", "js", "ts", "sql", "reg", "ini", "conf", "cfg"].includes(e)) return [FileCode, "text-ink-500"];
  if (mime.startsWith("text/") || ["doc", "docx", "odt", "rtf", "md", "txt", "log"].includes(e)) return [FileText, "text-sky-600"];
  return [File, "text-ink-400"];
}

export function FileTypeIcon({ file, className }: { file: Named; className?: string }) {
  const [Icon, color] = fileIcon(file);
  return <Icon className={cx("size-4 shrink-0", color, className)} />;
}

/** Short human label for the type column. */
export function fileTypeLabel(f: Named): string {
  const e = ext(f.name);
  if (e && e.length <= 5) return e.toUpperCase();
  const mime = (f.mime ?? "").split(";")[0]!;
  return mime.split("/").pop() || "File";
}

export const MAX_UPLOAD_BYTES = 50 * 1024 * 1024;
