// One library file: its versions (with signature and VirusTotal), where it is used, and the devices that have it.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowLeft, CheckCircle2, Download, EyeOff, FileArchive, FileStack, ListTree, MoreHorizontal, Pencil, RefreshCw, Send, Trash2, Upload,
} from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { DataTable, useList, type Column } from "@/components/table";
import {
  Badge, Button, Card, DL, EmptyState, ErrorNote, HelpTip, Loading, Menu, MetaList, Modal, PageHeader, Spinner, Tooltip, useFeedback, type MenuItem,
} from "@/components/ui";
import { api, errorMessage, noPage, type List } from "@/lib/api";
import { fmtBytes, fmtDateTime, plural, timeAgo } from "@/lib/format";
import {
  DEFAULT_IT_FOLDER, devicePath, errorData, errorIs, LIBRARY_AGENT, scopeLabel, shortSha,
  type LibraryDevice, type LibraryFileDetail, type LibraryUse, type LibraryVersion, type LibraryVirusTotal,
} from "@/lib/library";
import { useCan, useCanEdit, useInvalidate, useMode, useScope } from "@/lib/scope";
import { Chips, DeviceWithClient } from "@/pages/rmm/parts";
import { DevicePickerDialog, type PickedDevice } from "../DevicePicker";
import { CopyButton } from "@/pages/psa/common";
import { RowMenu } from "../shared";
import { DeviceState, FileFields, formOf, formPayload, formProblems, SignatureText, UsedByList, VirusTotalText, type FileForm } from "./parts";
import { flaggedCount, UploadDialog } from "./UploadDialog";

type Skipped = { device_id: number; device_name: string | null; reason: string };

const downloadUrl = (fileId: number, versionId: number) => `/api/v1/rmm/library/${fileId}/versions/${versionId}/download`;

/** Starts a browser download (the server answers with the file as an attachment). */
function download(fileId: number, v: LibraryVersion) {
  const a = document.createElement("a");
  a.href = downloadUrl(fileId, v.id);
  a.download = "";
  document.body.appendChild(a);
  a.click();
  a.remove();
}

function EditDialog({ file, open, onClose, onSaved }: { file: LibraryFileDetail; open: boolean; onClose: () => void; onSaved: () => void }) {
  const { single } = useMode();
  const { toast } = useFeedback();
  const [form, setForm] = useState<FileForm>(formOf(file));
  const [showErrors, setShowErrors] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (!open) return;
    setForm(formOf(file));
    setShowErrors(false);
    setError(null);
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps
  const problems = formProblems(form, file.is_zip, single);
  const submit = async () => {
    setShowErrors(true);
    if (Object.keys(problems).length) return setError(new Error("Fix the highlighted fields first."));
    setBusy(true);
    setError(null);
    try {
      await api.patch(`/rmm/library/${file.id}`, formPayload(form, file.is_zip, single));
      toast("File saved. Devices follow at their next policy refresh.");
      onSaved();
      onClose();
    } catch (e) {
      setError(new Error(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      open={open}
      onClose={onClose}
      size="lg"
      title={`Edit ${file.name}`}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} onClick={() => void submit()}>Save changes</Button></>}
    >
      <form onSubmit={(e) => { e.preventDefault(); void submit(); }} className="space-y-4">
        <FileFields form={form} set={(patch) => setForm((f) => ({ ...f, ...patch }))} zip={file.is_zip} problems={showErrors ? problems : {}} editing={file} />
        {form.file_name !== file.file_name && <p className="text-[12.5px] text-ink-500">Devices place it under the new name and remove the old one.</p>}
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

/** What a zip version holds (`GET .../entries`). */
function EntriesDialog({ file, version, onClose }: { file: LibraryFileDetail; version: LibraryVersion | null; onClose: () => void }) {
  const [limit, setLimit] = useState(200);
  useEffect(() => setLimit(200), [version?.id]);
  const { data, error, isLoading, isFetching } = useQuery({
    queryKey: ["library-entries", file.id, version?.id, limit],
    queryFn: () => api.get<List<{ path: string; size: number }>>(`/rmm/library/${file.id}/versions/${version!.id}/entries`, { limit }),
    enabled: !!version,
    placeholderData: (prev) => prev,
  });
  return (
    <Modal
      open={!!version}
      onClose={onClose}
      size="lg"
      title={version ? `Version ${version.version}: contents` : ""}
      description={version?.zip ? `${plural(version.zip.entries, "entry", "entries")}, ${fmtBytes(version.zip.unpacked_size)} unpacked` : undefined}
      footer={<Button onClick={onClose}>Close</Button>}
    >
      {error ? <ErrorNote error={error} /> : isLoading ? <Loading /> : (
        <div className="overflow-hidden rounded-lg border border-ink-200">
          <ul className="max-h-[55vh] divide-y divide-ink-100 overflow-y-auto">
            {(data?.items ?? []).map((e) => (
              <li key={e.path} className="flex items-center justify-between gap-3 px-3 py-1.5 text-[13px]">
                <code className="min-w-0 font-mono text-[12.5px] break-all text-ink-800">{e.path}</code>
                <span className="shrink-0 text-ink-500 tabular-nums">{fmtBytes(e.size)}</span>
              </li>
            ))}
          </ul>
          {(data?.total ?? 0) > (data?.items.length ?? 0) && (
            <div className="flex items-center justify-between gap-2 border-t border-ink-100 bg-ink-50/60 px-3 py-1.5 text-[12.5px] text-ink-500">
              <span>Showing {data!.items.length.toLocaleString()} of {data!.total.toLocaleString()}</span>
              <Button size="sm" variant="ghost" loading={isFetching} onClick={() => setLimit((l) => l + 500)}>Show more</Button>
            </div>
          )}
        </div>
      )}
    </Modal>
  );
}

function VersionsCard({ file, canEdit, canDownload, onChanged }: { file: LibraryFileDetail; canEdit: boolean; canDownload: boolean; onChanged: () => void }) {
  const { toast, confirm } = useFeedback();
  const [busyId, setBusyId] = useState<number | null>(null);
  const [contents, setContents] = useState<LibraryVersion | null>(null);
  const showVt = file.versions.some((v) => v.virustotal);

  const makeCurrent = async (v: LibraryVersion) => {
    setBusyId(v.id);
    try {
      try {
        await api.post(`/rmm/library/${file.id}/versions/${v.id}/current`);
      } catch (e) {
        if (!errorIs(e, "Flagged")) throw e;
        const n = flaggedCount(errorData<LibraryVirusTotal>(e, "virustotal") ?? v.virustotal);
        if (!(await confirm({
          title: `VirusTotal flags version ${v.version}`,
          message: `${n ? `${n} ${n === 1 ? "engine flags" : "engines flag"} it` : "Engines on VirusTotal flag it"} as malicious or suspicious. Devices get the current version within minutes. Make it current anyway?`,
          confirmLabel: "Make it current anyway", danger: true,
        }))) return;
        await api.post(`/rmm/library/${file.id}/versions/${v.id}/current`, { confirm_flagged: true });
      }
      toast(`Version ${v.version} is current. Devices replace their copy within minutes.`);
      onChanged();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusyId(null);
    }
  };
  const lookUp = async (v: LibraryVersion) => {
    setBusyId(v.id);
    try {
      await api.post(`/rmm/library/${file.id}/versions/${v.id}/virustotal`);
      toast("VirusTotal looked it up again");
      onChanged();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusyId(null);
    }
  };
  const remove = async (v: LibraryVersion) => {
    if (!(await confirm({ title: `Delete version ${v.version}?`, message: "It is removed from the server and can no longer be made current.", confirmLabel: "Delete version", danger: true }))) return;
    setBusyId(v.id);
    try {
      await api.del(`/rmm/library/${file.id}/versions/${v.id}`);
      toast(`Version ${v.version} deleted`);
      onChanged();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusyId(null);
    }
  };

  return (
    <Card title="Versions" help="The newest five versions are kept, and the current one always. Devices get the current version." pad={false}>
      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left text-[13.5px]">
          <thead>
            <tr className="border-b border-ink-100 bg-ink-50/60 text-[11px] font-semibold tracking-wider whitespace-nowrap text-ink-500 uppercase">
              <th className="px-4 py-2">Version</th>
              <th className="px-3 py-2 text-right max-sm:hidden">Size</th>
              <th className="px-3 py-2 max-2xl:hidden">SHA-256</th>
              <th className="px-3 py-2 max-lg:hidden">Uploaded</th>
              <th className="px-3 py-2 max-md:hidden">
                Signature<HelpTip className="ml-1">The Authenticode signature, as the first device that checked the version reported it.</HelpTip>
              </th>
              {showVt && <th className="px-3 py-2">VirusTotal<HelpTip className="ml-1">Only the SHA-256 is sent to VirusTotal, never the file.</HelpTip></th>}
              <th className="w-10 px-3 py-2" />
            </tr>
          </thead>
          <tbody>
            {file.versions.map((v) => {
              const menu: MenuItem[] = [
                ...(canDownload ? [{ label: "Download", icon: Download, onSelect: () => download(file.id, v) }] : []),
                ...(v.zip ? [{ label: "Show contents", icon: ListTree, onSelect: () => setContents(v) }] : []),
                ...(canEdit && !v.current ? [{ label: "Make current", icon: CheckCircle2, onSelect: () => void makeCurrent(v) }] : []),
                ...(canEdit && v.virustotal ? [{ label: "Look up again", icon: RefreshCw, onSelect: () => void lookUp(v) }] : []),
                ...(canEdit && !v.current ? ["separator" as const, { label: "Delete version", icon: Trash2, danger: true, onSelect: () => void remove(v) }] : []),
              ];
              return (
                <tr key={v.id} className="border-b border-ink-100 align-top last:border-0">
                  <td className="px-4 py-2.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-ink-900 tabular-nums">v{v.version}</span>
                      {v.current && <Badge tone="green" dot>Current</Badge>}
                    </div>
                    {v.note && <p className="mt-0.5 max-w-xs text-[12.5px] text-ink-600">{v.note}</p>}
                    {v.zip && (
                      <button type="button" className="mt-0.5 inline-flex items-center gap-1 text-[12.5px] text-brand-700 hover:underline" onClick={() => setContents(v)}>
                        <FileArchive className="size-3.5" />{plural(v.zip.entries, "entry", "entries")}, {fmtBytes(v.zip.unpacked_size)} unpacked
                      </button>
                    )}
                  </td>
                  <td className="px-3 py-2.5 text-right whitespace-nowrap tabular-nums max-sm:hidden">{fmtBytes(v.size)}</td>
                  <td className="px-3 py-2.5 max-2xl:hidden">
                    <span className="inline-flex items-center gap-1">
                      <Tooltip content={<span className="break-all font-mono">{v.sha256}</span>}><code className="font-mono text-[12px] text-ink-600">{shortSha(v.sha256)}…</code></Tooltip>
                      <CopyButton text={v.sha256} iconOnly label="Copy the SHA-256" />
                    </span>
                  </td>
                  <td className="px-3 py-2.5 whitespace-nowrap text-ink-600 max-lg:hidden">
                    <Tooltip content={<>{fmtDateTime(v.created_at)}{v.original_name ? <> · uploaded as {v.original_name}</> : null}</>}>
                      <span>{timeAgo(v.created_at)}</span>
                    </Tooltip>
                    {v.uploaded_by_name && <span className="block text-[12px] text-ink-400">by {v.uploaded_by_name}</span>}
                  </td>
                  <td className="px-3 py-2.5 max-md:hidden"><SignatureText v={v} /></td>
                  {showVt && <td className="px-3 py-2.5">{busyId === v.id ? <Spinner className="size-4" /> : <VirusTotalText vt={v.virustotal} sha256={v.sha256} />}</td>}
                  <td className="px-3 py-2.5">
                    <div className="flex items-center justify-end gap-1">
                      {canEdit && !v.current && <Button size="sm" loading={busyId === v.id} onClick={() => void makeCurrent(v)} className="max-2xl:hidden">Make current</Button>}
                      <RowMenu label={`Actions for version ${v.version}`} items={menu} />
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <EntriesDialog file={file} version={contents} onClose={() => setContents(null)} />
    </Card>
  );
}

const SOURCE_LABEL: Record<string, string> = { policy: "Policy", job: "Jobs" };

function DevicesCard({ file }: { file: LibraryFileDetail }) {
  const scope = useScope();
  const [state, setState] = useState("");
  const list = useList<LibraryDevice>(`/rmm/library/${file.id}/devices`, { ...scope.query, state: state || undefined }, { pageSize: 50 });
  const current = file.current_version?.id;
  const columns: Column<LibraryDevice>[] = [
    {
      key: "device", header: "Device",
      cell: (d) => <DeviceWithClient id={d.device_id} clientId={d.client_id} name={d.device_name} online={d.online} clientName={scope.clientId ? null : d.client_name} tab="software" />,
    },
    {
      key: "state", header: "State",
      cell: (d) => (d.agent_supported === false ? (
        <Tooltip content={`Devices need agent ${LIBRARY_AGENT} or later to receive library files.`}><span><Badge tone="yellow">Agent too old</Badge></span></Tooltip>
      ) : (
        <div className="min-w-0">
          <DeviceState state={d.state} />
          {d.error && <p className="mt-0.5 max-w-sm text-[12.5px] break-words text-red-700">{d.error}</p>}
        </div>
      )),
    },
    {
      key: "version", header: "Version", className: "whitespace-nowrap",
      cell: (d) => (d.version ? (
        <span className="tabular-nums">v{d.version}{d.version_id !== current && <span className="ml-1 text-[12px] text-amber-700">older</span>}</span>
      ) : <span className="text-ink-300">—</span>),
    },
    { key: "path", header: "Path", className: "max-lg:hidden", cell: (d) => (d.path ? <code className="font-mono text-[12px] break-all text-ink-700 2xl:break-normal">{d.path}</code> : <span className="text-ink-300">—</span>) },
    {
      key: "sources", header: "Kept for", wide: true, help: "Policy: its policy keeps it. Jobs: a script or Send to devices fetched it; it stays 30 days after its last use.",
      cell: (d) => (d.sources?.length ? <span className="text-ink-600">{d.sources.map((s) => SOURCE_LABEL[s] ?? s).join(", ")}</span> : <span className="text-ink-300">—</span>),
    },
    {
      key: "checked_at", header: "Checked", className: "whitespace-nowrap",
      cell: (d) => (d.checked_at ? <Tooltip content={fmtDateTime(d.checked_at)}><span className="text-ink-600">{timeAgo(d.checked_at)}</span></Tooltip> : <span className="text-ink-300">Never</span>),
    },
  ];
  const counts = file.devices ?? { present: 0, pending: 0, failed: 0 };
  return (
    <section>
      <h2 className="mb-2 flex items-center gap-1.5 text-[13px] font-semibold tracking-wide text-ink-700 uppercase">
        Devices
        <HelpTip>Devices that should have the file (their policy keeps it) and devices that reported it. Pending: waiting, downloading, on an older version, or offline.</HelpTip>
      </h2>
      <DataTable
        columns={columns}
        list={list}
        rowKey={(d) => d.device_id}
        hideSearch
        dense
        toolbar={
          <Chips
            value={state}
            onChange={setState}
            options={[
              { id: "", label: "All" },
              { id: "present", label: "Present", count: scope.clientId ? null : counts.present },
              // No count: devices that have not reported the file yet are pending here, but not in the file's counts.
              { id: "pending", label: "Pending" },
              { id: "failed", label: "Failed", count: scope.clientId ? null : counts.failed, tone: "red" },
            ]}
          />
        }
        empty={
          <EmptyState title={state ? "No devices in this state" : "No device has it yet"}>
            {state ? undefined : "Add it to a policy's Files section to keep it on devices, or send it to chosen devices."}
          </EmptyState>
        }
      />
    </section>
  );
}

function Page({ id }: { id: number }) {
  const scope = useScope();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const invalidate = useInvalidate();
  const { single } = useMode();
  const { toast, confirm } = useFeedback();
  const canEdit = useCanEdit("library.edit");
  const canRun = useCanEdit("devices.run");
  const canDownload = useCan(["library.edit", "devices.run"]);
  const { data: file, error, isLoading } = useQuery({
    queryKey: ["library-file", id],
    queryFn: () => api.get<LibraryFileDetail>(`/rmm/library/${id}`),
    // VirusTotal answers and device states arrive on their own: look again while a lookup is pending.
    refetchInterval: (q) => (q.state.data?.versions?.some((v) => v.virustotal?.state === "pending") ? 5000 : 30_000),
  });
  const [editing, setEditing] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [sending, setSending] = useState(false);
  const [sent, setSent] = useState<{ queued: number; skipped: Skipped[] } | null>(null);
  const [blocked, setBlocked] = useState<LibraryUse[] | null>(null);

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["library-file", id] });
    invalidate("list");
  };

  if (noPage(error, file)) {
    return (
      <>
        <BackLink to={scope.to("/file-library")} />
        <ErrorNote error={error} />
      </>
    );
  }
  if (isLoading || !file) return <Loading />;

  const current = file.current_version;
  const send = async (devices: PickedDevice[]) => {
    setSending(false);
    try {
      const res = await api.post<{ queued: number; skipped: Skipped[] }>(`/rmm/library/${file.id}/send`, {
        device_ids: devices.map((d) => d.id),
      });
      if (res.skipped?.length) setSent({ queued: res.queued, skipped: res.skipped });
      else toast(`Sent to ${plural(res.queued, "device")}. Each fetches it when it is online.`);
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const remove = async () => {
    if (!(await confirm({
      title: `Delete ${file.name}?`,
      message: "Every version is deleted from the server, and devices delete the file at their next sync.",
      confirmLabel: "Delete file", danger: true,
    }))) return;
    try {
      await api.del(`/rmm/library/${file.id}`);
      toast(`${file.name} deleted`);
      invalidate("list");
      navigate(scope.to("/file-library"));
    } catch (e) {
      if (errorIs(e, "InUse")) {
        setBlocked(errorData<LibraryUse[]>(e, "used_by") ?? file.used_by);
        return;
      }
      toast(errorMessage(e), "error");
    }
  };

  const menu: MenuItem[] = [
    ...(canEdit ? [{ label: "Edit", icon: Pencil, onSelect: () => setEditing(true) }] : []),
    ...(canEdit ? ["separator" as const, { label: "Delete file", icon: Trash2, danger: true, onSelect: () => void remove() }] : []),
  ];
  // One client in scope: the device picker lists only that client's devices.
  const pickerClient = !file.all_clients && file.clients.length === 1 ? file.clients[0]!.id : undefined;

  return (
    <>
      <BackLink to={scope.to("/file-library")} />
      <PageHeader
        icon={FileStack}
        title={file.name}
        subtitle={
          <MetaList>
            <code className="font-mono text-[12.5px] text-ink-700">{file.unpack === "folder" && file.unpack_path ? file.unpack_path : file.file_name}</code>
            {current && <span>{fmtBytes(current.size)}</span>}
            {current && <span>Version {current.version}</span>}
            {!single && <span>{scopeLabel(file)}</span>}
            {file.hidden && <Badge><EyeOff className="size-3" />Hidden from users</Badge>}
          </MetaList>
        }
        actions={
          <>
            {canDownload && current && <Button icon={Download} onClick={() => download(file.id, current)}>Download</Button>}
            {canRun && current && <Button icon={Send} onClick={() => setSending(true)}>Send to devices</Button>}
            {canEdit && <Button variant="primary" icon={Upload} onClick={() => setUploading(true)}>Upload new version</Button>}
            {menu.length > 0 && <Menu trigger={<Button icon={MoreHorizontal} aria-label="More actions" />} items={menu} />}
          </>
        }
      />
      <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_340px]">
        <div className="min-w-0">
          <VersionsCard file={file} canEdit={canEdit} canDownload={canDownload} onChanged={refresh} />
        </div>
        <div className="min-w-0 space-y-4">
          <Card title="Details" actions={canEdit && <Button size="sm" icon={Pencil} onClick={() => setEditing(true)}>Edit</Button>}>
            {file.description && <p className="mb-3 text-[13px] whitespace-pre-line text-ink-700">{file.description}</p>}
            <DL items={[
              [
                <span className="inline-flex items-center gap-1">On devices<HelpTip>The IT folder is {DEFAULT_IT_FOLDER} unless Administration › Settings › IT folder, or the client's settings, name another.</HelpTip></span>,
                <code className="font-mono text-[12.5px] break-all">{devicePath(file)}</code>,
              ],
              ...(file.is_zip ? [["Zip archive", file.unpack === "none" ? "Kept as it is" : file.unpack === "library" ? "Unpacked into the library" : "Unpacked into its own folder"] as [string, string]] : []),
              ...(!single ? [["Available to", file.all_clients ? "All clients" : file.clients.map((c) => c.name).join(", ")] as [string, string]] : []),
              ["Hidden from users", file.hidden ? "Yes: only SYSTEM and Administrators can read it" : "No"],
              ["Created", <>{timeAgo(file.created_at)}{file.created_by_name ? ` by ${file.created_by_name}` : ""}</>],
              ["Updated", <>{timeAgo(file.updated_at)}{file.updated_by_name ? ` by ${file.updated_by_name}` : ""}</>],
            ]} />
          </Card>
          <Card title="Used by" help="Policies keep the file on their devices. Scripts and scheduled tasks name it in a Library file variable.">
            <UsedByList items={file.used_by ?? []} empty="Nothing uses it yet. Add it to a policy's Files section, or name it in a script's Library file variable." />
          </Card>
        </div>
      </div>

      <div className="mt-4"><DevicesCard file={file} /></div>

      {canEdit && <EditDialog file={file} open={editing} onClose={() => setEditing(false)} onSaved={refresh} />}
      {canEdit && <UploadDialog open={uploading} onClose={() => setUploading(false)} target={file} onDone={refresh} />}
      <DevicePickerDialog
        open={sending}
        multiple
        clientId={pickerClient}
        title={`Send ${file.name} to devices`}
        description={file.all_clients ? undefined : `Available to ${scopeLabel(file)}. Devices of other clients are skipped.`}
        confirmLabel="Send"
        onClose={() => setSending(false)}
        onPick={(d) => void send(d)}
      />
      <Modal
        open={!!sent}
        onClose={() => setSent(null)}
        title={sent?.queued ? "Sent to devices" : "Not sent"}
        footer={<Button variant="primary" onClick={() => setSent(null)}>Done</Button>}
      >
        {sent && (
          <div className="space-y-3 text-[13px]">
            <p className="text-ink-700">{sent.queued ? `Queued for ${plural(sent.queued, "device")}. Each fetches it when it is online.` : "No device was queued."}</p>
            <div>
              <div className="mb-1 font-medium text-ink-800">Skipped</div>
              <ul className="divide-y divide-ink-100 rounded-lg border border-ink-200">
                {sent.skipped.map((s) => (
                  <li key={s.device_id} className="px-3 py-2">
                    <span className="font-medium text-ink-900">{s.device_name ?? `Device #${s.device_id}`}</span>
                    <span className="block text-ink-600">{s.reason}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        )}
      </Modal>
      <Modal
        open={!!blocked}
        onClose={() => setBlocked(null)}
        title={`${file.name} is still in use`}
        description="Remove it from these first, then delete the file."
        footer={<Button variant="primary" onClick={() => setBlocked(null)}>OK</Button>}
      >
        <UsedByList items={blocked ?? []} />
      </Modal>
    </>
  );
}

function BackLink({ to }: { to: string }) {
  return (
    <Link to={to} className="mb-3 inline-flex items-center gap-1.5 text-[13px] font-medium text-ink-500 hover:text-ink-900">
      <ArrowLeft className="size-3.5" /> File library
    </Link>
  );
}

export default function FilePage() {
  const { id } = useParams();
  const numeric = Number(id);
  if (!Number.isInteger(numeric) || numeric <= 0) {
    return <EmptyState icon={FileStack} title="File not found">The address does not point to a file in the library.</EmptyState>;
  }
  return <Page key={numeric} id={numeric} />;
}
