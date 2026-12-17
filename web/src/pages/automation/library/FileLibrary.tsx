// The file library: files devices receive (installers, tools, configuration files), each with numbered versions.
import { EyeOff, FileStack, FolderOpen, Upload } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate } from "react-router";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, Button, EmptyState, PageHeader, Tooltip } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { fmtBytes, fmtDateTime, plural, timeAgo } from "@/lib/format";
import { scopeLabel, shortSha, type LibraryFile } from "@/lib/library";
import { useCanEdit, useMode, useScope } from "@/lib/scope";
import { CopyButton } from "@/pages/psa/common";
import { DeviceCounts } from "./parts";
import { UploadDialog } from "./UploadDialog";

export default function FileLibrary() {
  const scope = useScope();
  const navigate = useNavigate();
  const { single } = useMode();
  // Uploading acts across clients (Manage the file library); the server refuses it to everyone else.
  const canEdit = useCanEdit("library.edit");
  const list = useList<LibraryFile>("/rmm/library", scope.query, { sort: "name" });
  const [uploading, setUploading] = useState(false);

  const columns: Column<LibraryFile>[] = [
    {
      key: "name", header: "Name", sort: true,
      cell: (f) => (
        <div className="min-w-0 max-w-sm">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
            <Link to={scope.to(`/file-library/${f.id}`)} className="font-medium text-ink-900 hover:text-brand-700">{f.name}</Link>
            {f.hidden && <Tooltip content="Only SYSTEM and Administrators can read it on devices."><span><Badge><EyeOff className="size-3" />Hidden</Badge></span></Tooltip>}
          </div>
          {f.description && <p className="mt-0.5 line-clamp-1 text-[12.5px] text-ink-500">{f.description}</p>}
          <code className="mt-0.5 block truncate font-mono text-[12px] text-ink-500 md:hidden">{f.file_name}</code>
        </div>
      ),
    },
    {
      key: "file_name", header: "On the device", sort: true, className: "max-md:hidden",
      help: "The name in the IT folder's Library on every device, or the folder an archive is unpacked into.",
      cell: (f) => (
        <span className="inline-flex items-center gap-1.5">
          {f.unpack !== "none" && <Tooltip content={f.unpack === "folder" ? `Unpacked into ${f.unpack_path}` : "Unpacked into a folder in the library"}><FolderOpen className="size-3.5 shrink-0 text-ink-400" /></Tooltip>}
          <code className="font-mono text-[12.5px] text-ink-800">{f.unpack === "folder" && f.unpack_path ? f.unpack_path : f.file_name}</code>
        </span>
      ),
    },
    { key: "size", header: "Size", sort: true, className: "text-right whitespace-nowrap tabular-nums max-sm:hidden", cell: (f) => (f.current_version ? fmtBytes(f.current_version.size) : "—") },
    {
      key: "version", header: "Version", className: "whitespace-nowrap",
      cell: (f) => (f.current_version ? (
        <Tooltip content={`${plural(f.version_count, "version")} kept`}><span className="tabular-nums">v{f.current_version.version}</span></Tooltip>
      ) : <span className="text-ink-300">—</span>),
    },
    {
      key: "sha256", header: "SHA-256", wide: true,
      cell: (f) => (f.current_version ? (
        <span className="inline-flex items-center gap-1" data-noclick>
          <Tooltip content={<span className="break-all font-mono">{f.current_version.sha256}</span>}><code className="font-mono text-[12px] text-ink-600">{shortSha(f.current_version.sha256)}…</code></Tooltip>
          <CopyButton text={f.current_version.sha256} iconOnly label="Copy the SHA-256" />
        </span>
      ) : null),
    },
    ...(!single ? [{
      key: "clients", header: "Available to", className: "max-lg:hidden",
      cell: (f: LibraryFile) => (f.all_clients ? <span className="text-ink-600">All clients</span> : (
        <Tooltip content={f.clients.map((c) => c.name).join(", ") || "No clients"}><span className="line-clamp-2 max-w-56 text-ink-800">{scopeLabel(f, 2)}</span></Tooltip>
      )),
    } satisfies Column<LibraryFile>] : []),
    {
      key: "used_by", header: "Used by", className: "text-right tabular-nums max-xl:hidden",
      help: "Policies, scripts, and scheduled tasks that name the file.",
      cell: (f) => (f.used_by_count ? f.used_by_count : <span className="text-ink-300">0</span>),
    },
    { key: "devices", header: "Devices", cell: (f) => <DeviceCounts d={f.devices} /> },
    {
      key: "updated_at", header: "Updated", sort: true, className: "whitespace-nowrap max-2xl:hidden",
      cell: (f) => (
        <Tooltip content={fmtDateTime(f.updated_at)}>
          <span className="text-ink-600">{timeAgo(f.updated_at)}{f.updated_by_name && <span className="text-ink-400"> by {f.updated_by_name}</span>}</span>
        </Tooltip>
      ),
    },
  ];

  const uploadButton = canEdit && <Button variant="primary" icon={Upload} onClick={() => setUploading(true)}>Upload file</Button>;
  return (
    <>
      <PageHeader
        icon={FileStack}
        title="File library"
        subtitle={<><ScopeNote />{!scope.clientId && <span>Installers, tools, and configuration files that devices keep in their IT folder.</span>}</>}
        actions={uploadButton}
      />
      <DataTable
        columns={columns}
        list={list}
        rowHref={(f) => scope.to(`/file-library/${f.id}`)}
        searchPlaceholder="Search files or SHA-256…"
        empty={
          <EmptyState icon={FileStack} title={list.q ? "No files match" : "No files yet"} action={!list.q ? uploadButton || undefined : undefined}>
            {list.q
              ? "Try a different search."
              : "Upload a file once, and devices of the clients you choose keep it in a folder only SYSTEM and Administrators can change. Scripts get its path."}
          </EmptyState>
        }
      />
      <UploadDialog
        open={uploading}
        onClose={() => setUploading(false)}
        onDone={({ file }) => {
          list.refetch();
          if (file?.id) navigate(scope.to(`/file-library/${file.id}`));
        }}
      />
    </>
  );
}
