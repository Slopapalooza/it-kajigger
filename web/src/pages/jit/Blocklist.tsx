// Blocklist: programs the product never elevates, digests blocked in an emergency, and the narrow exceptions that
// waive a configurable restriction. "Deny elevation" is the only control in this build; blocking execution is a
// different thing the product does not do.
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, Ban, Monitor, Pencil, Plus, ShieldBan, Trash2, Undo2 } from "lucide-react";
import { useMemo, useState } from "react";
import { LookupSelect, TagsInput } from "@/components/form";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, Button, Card, Checkbox, cx, EmptyState, ErrorNote, Field, HelpTip, Input, Loading, Modal, PageHeader, Select, Switch, Textarea, useFeedback } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { errorMessage } from "@/lib/api";
import { dateInput, fmtDate, plural } from "@/lib/format";
import { useCanEdit, useInvalidate, useMode, useScope } from "@/lib/scope";
import { DevicePickerDialog, deviceLabel } from "@/pages/automation/DevicePicker";
import { useTechnicians } from "@/pages/psa/pickers";
import { FolderIndex, FolderSelect, useFolders } from "@/pages/rmm/folders";
import {
  jitApi, jitKey, PERM, withGlobal, type BlockEntry, type BlockEntryBody, type BlockProfile, type BlockProfileBody, type ExceptionBody, type ExceptionRestriction,
  type JitException,
} from "./api";
import { JitNav } from "./JitNav";
import { Digest, PlainText, sentence, useAllClients, When } from "./shared";

const HEX64 = /^[0-9a-f]{64}$/;

const CATEGORIES = ["script_host", "interpreter", "proxy_execution", "build_tools", "persistence", "security_tools", "drivers", "remote_tools", "other"];
const CATEGORY_LABELS: Record<string, string> = {
  script_host: "Legacy script hosts", interpreter: "Shells and interpreters", proxy_execution: "Proxy execution (rundll32, regsvr32, msiexec)",
  build_tools: "Compilers, MSBuild, debuggers", persistence: "Services, tasks, local accounts", security_tools: "Security tool changes",
  drivers: "Drivers", remote_tools: "Remote tools", reputation_malicious: "Flagged on VirusTotal", other: "Other",
};

// The first three are Safety limits: the labels match the Settings page (GUARDRAILS in guardrails.tsx).
const RESTRICTIONS: Record<ExceptionRestriction, { label: string; hint: string }> = {
  require_scan: { label: "Require a malware scan result", hint: "Lets the listed files be decided without a scan result." },
  deny_unsigned_auto: { label: "Never approve unsigned files automatically", hint: "Lets automatic rules approve the listed unsigned files." },
  deny_on_scan_unavailable: { label: "Deny when the file cannot be scanned", hint: "Sends the listed files to a technician instead of denying them when there is no scan." },
  reputation_malicious: { label: "VirusTotal deny threshold", hint: "Lifts the hard deny for the listed digests only. Use after a security investigation of a false positive." },
};

// ---------------------------------------------------------------- entries

function EntryDialog({ entry, profile, onClose }: { entry: BlockEntry | null; profile: BlockProfile; onClose: () => void }) {
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const [v, setV] = useState<BlockEntryBody>(() => entry
    ? { category: entry.category, match: { sha256: entry.match.sha256 ?? [], original_filename: entry.match.original_filename ?? [], signer_subject_sha256: entry.match.signer_subject_sha256 ?? [] }, user_message: entry.user_message ?? "", note: entry.note ?? "", enabled: entry.enabled }
    : { category: "other", match: { sha256: [], original_filename: [], signer_subject_sha256: [] }, user_message: "", note: "", enabled: true });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const m = v.match;
  const setMatch = (p: Partial<BlockEntryBody["match"]>) => setV((x) => ({ ...x, match: { ...x.match, ...p } }));
  const badHash = [...(m.sha256 ?? []), ...(m.signer_subject_sha256 ?? [])].some((h) => !HEX64.test(h));
  const byDigest = (m.sha256?.length ?? 0) > 0;
  const byIdentity = (m.original_filename?.length ?? 0) > 0 && (m.signer_subject_sha256?.length ?? 0) > 0;
  const halfIdentity = !byDigest && ((m.original_filename?.length ?? 0) > 0) !== ((m.signer_subject_sha256?.length ?? 0) > 0);
  const valid = (byDigest || byIdentity) && !badHash;

  const save = async () => {
    setBusy(true);
    setError(null);
    const body: BlockEntryBody = {
      ...v,
      match: byDigest ? { sha256: m.sha256 } : { original_filename: m.original_filename, signer_subject_sha256: m.signer_subject_sha256 },
    };
    try {
      if (entry) await jitApi.saveBlockEntry(entry.id, body);
      else await jitApi.createBlockEntry(profile.id, body);
      toast("Saved. Devices get it with their next policy.");
      invalidate("jit");
      onClose();
    } catch (e) {
      setError(new Error(errorMessage(e)));
      setBusy(false);
    }
  };

  return (
    <Modal open onClose={onClose} title={entry ? "Edit blocklist entry" : `New entry in ${profile.name}`} size="lg"
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} disabled={!valid} onClick={save}>Save</Button></>}>
      <div className="space-y-4">
        {entry?.placeholder && <p className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-950">This is a seeded placeholder. Saving it marks it as reviewed.</p>}
        <Field label="Category">
          <Select value={v.category} onChange={(e) => setV({ ...v, category: e.target.value })}>
            {[...new Set([...CATEGORIES, v.category])].map((c) => <option key={c} value={c}>{CATEGORY_LABELS[c] ?? sentence(c)}</option>)}
          </Select>
        </Field>
        <Field label="SHA-256 digests" hint="Exact files. Press Enter after each. When digests are given, the name fields below are not used.">
          <TagsInput value={m.sha256 ?? []} onChange={(x) => setMatch({ sha256: x.map((h) => h.trim().toLowerCase()) })} placeholder="64 hexadecimal characters" />
        </Field>
        <fieldset disabled={byDigest} className="min-w-0 space-y-4 rounded-lg border border-ink-200 px-3 py-3 disabled:opacity-60">
          <legend className="px-1 text-[13px] font-medium text-ink-700">Or by identity (both needed)</legend>
          <Field label="Original file names" hint="From the file's version resource, for example mshta.exe. Renaming the file on disk does not change it.">
            <TagsInput value={m.original_filename ?? []} disabled={byDigest} onChange={(x) => setMatch({ original_filename: x })} placeholder="mshta.exe" />
          </Field>
          <Field label="Signer subject SHA-256" hint="The SHA-256 of the signer subject text. A file name alone is never enough.">
            <TagsInput value={m.signer_subject_sha256 ?? []} disabled={byDigest} onChange={(x) => setMatch({ signer_subject_sha256: x.map((h) => h.trim().toLowerCase()) })} />
          </Field>
        </fieldset>
        {badHash && <p className="text-[12.5px] text-red-700">Each digest must be 64 hexadecimal characters.</p>}
        {halfIdentity && <p className="text-[12.5px] text-red-700">Give both the original file names and the signer subject SHA-256.</p>}
        <Field label="Message to the user" hint="Shown on the device when a request is refused. Plain text."><Textarea rows={2} maxLength={500} value={v.user_message} onChange={(e) => setV({ ...v, user_message: e.target.value })} /></Field>
        <Field label="Note" hint="Why it is on the list, for the next reviewer."><Textarea rows={2} maxLength={1000} value={v.note} onChange={(e) => setV({ ...v, note: e.target.value })} /></Field>
        <Checkbox checked={v.enabled} onChange={(x) => setV({ ...v, enabled: x })} label="On" />
        <ErrorNote error={error} />
      </div>
    </Modal>
  );
}

function ProfileDialog({ profile, onClose }: { profile: BlockProfile | null; onClose: () => void }) {
  const scope = useScope();
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const { single } = useMode();
  const [v, setV] = useState<BlockProfileBody>(() => profile
    ? { client_id: profile.client_id, name: profile.name, description: profile.description ?? "", enabled: profile.enabled }
    : { client_id: scope.clientId ?? null, name: "", description: "", enabled: true });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      if (profile) await jitApi.saveBlockProfile(profile.id, v);
      else await jitApi.createBlockProfile(v);
      toast("Saved.");
      invalidate("jit");
      onClose();
    } catch (e) {
      setError(new Error(errorMessage(e)));
      setBusy(false);
    }
  };
  return (
    <Modal open onClose={onClose} title={profile ? "Edit profile" : "New blocklist profile"}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} disabled={!v.name.trim()} onClick={save}>Save</Button></>}>
      <div className="space-y-4">
        <Field label="Name" required><Input maxLength={200} value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} /></Field>
        <Field label="Description"><Textarea rows={2} maxLength={1000} value={v.description} onChange={(e) => setV({ ...v, description: e.target.value })} /></Field>
        {!single && (
          <Field label="Client" hint="Empty: applies to every client.">
            <LookupSelect lookup={{ path: "/clients" }} value={v.client_id} onChange={(c) => setV({ ...v, client_id: c })} placeholder="All clients" />
          </Field>
        )}
        <Checkbox checked={v.enabled} onChange={(x) => setV({ ...v, enabled: x })} label="On" />
        <ErrorNote error={error} />
      </div>
    </Modal>
  );
}

/** A short name for an entry, for screen readers: its category and what it matches. */
function entryName(e: BlockEntry): string {
  const what = e.match.original_filename?.length ? e.match.original_filename.join(", ") : e.match.sha256?.length ? `${e.match.sha256.length} digest${e.match.sha256.length === 1 ? "" : "s"}` : `entry ${e.id}`;
  return `${CATEGORY_LABELS[e.category] ?? sentence(e.category)}: ${what}`;
}

/** What an entry blocks, in words: exact files, or programs by original name and signer. */
function EntryMatch({ e }: { e: BlockEntry }) {
  const names = e.match.original_filename ?? [];
  const signers = e.match.signer_subject_sha256?.length ?? 0;
  const digests = e.match.sha256?.length ?? 0;
  return (
    <div className="text-[12.5px] text-ink-700">
      {digests > 0 && <div>{plural(digests, "exact file")} (by SHA-256)</div>}
      {digests === 0 && names.length > 0 && (
        <div>Programs originally named <PlainText value={names.join(", ")} mono />{signers > 0 && <>, signed by {plural(signers, "publisher")}</>}</div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- exceptions

/** The end of the chosen day, but never more than 90 days from now (the server's limit). */
function expiryIso(day: string): string {
  const end = new Date(`${day}T23:59:59`).getTime();
  const limit = Date.now() + 90 * 86400_000 - 60_000;
  return new Date(Math.min(end, limit)).toISOString();
}

function ExceptionDialog({ onClose }: { onClose: () => void }) {
  const allClients = useAllClients();
  const scope = useScope();
  const { single, companyId } = useMode();
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const technicians = useTechnicians();
  const max = new Date(Date.now() + 90 * 86400_000).toISOString().slice(0, 10);
  const [v, setV] = useState<ExceptionBody>({
    scope_type: scope.clientId || single || !allClients ? "client" : "global", scope_id: scope.clientId ?? (single ? companyId ?? null : null),
    restriction: "require_scan", sha256: [], justification: "", owner_id: null,
    expires_at: new Date(Date.now() + 30 * 86400_000).toISOString().slice(0, 10),
  });
  const [clientId, setClientId] = useState<number | null>(scope.clientId ?? (single ? companyId ?? null : null));
  const [deviceName, setDeviceName] = useState("");
  const [picking, setPicking] = useState(false);
  const folders = useFolders(clientId, v.scope_type === "folder" && !!clientId);
  const folderIndex = useMemo(() => new FolderIndex(folders.data?.items ?? []), [folders.data]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const badHash = v.sha256.some((h) => !HEX64.test(h));
  const needsDigests = v.restriction === "reputation_malicious";
  const valid = v.justification.trim().length >= 10 && !badHash && (!needsDigests || v.sha256.length > 0) && !!v.expires_at && v.expires_at <= max
    && (v.scope_type === "global" || !!v.scope_id);

  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      await jitApi.createException({ ...v, justification: v.justification.trim(), expires_at: expiryIso(v.expires_at) });
      toast("Exception created. Devices get it with their next policy.");
      invalidate("list", "jit");
      onClose();
    } catch (e) {
      setError(new Error(errorMessage(e)));
      setBusy(false);
    }
  };

  return (
    <Modal open onClose={onClose} title="New exception" size="lg"
      description="An exception turns off one safety limit, in one place, until it expires. Malware found by a scan, quarantine, and blocklist entries cannot be waived."
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} disabled={!valid} onClick={save}>Create exception</Button></>}>
      <div className="space-y-4">
        <Field label="Safety limit to turn off" hint={RESTRICTIONS[v.restriction].hint}>
          <Select value={v.restriction} onChange={(e) => setV({ ...v, restriction: e.target.value as ExceptionRestriction })}>
            {(Object.keys(RESTRICTIONS) as ExceptionRestriction[]).map((r) => <option key={r} value={r}>{RESTRICTIONS[r].label}</option>)}
          </Select>
        </Field>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Applies to" help="Narrower is safer: waive the restriction only where it is needed.">
            <Select value={v.scope_type} onChange={(e) => {
              const t = e.target.value as ExceptionBody["scope_type"];
              setV({ ...v, scope_type: t, scope_id: t === "client" ? clientId : null });
              setDeviceName("");
            }}>
              {!single && <option value="global" disabled={!allClients}>All clients{allClients ? "" : " (needs access to all clients)"}</option>}
              <option value="client">{single ? "The company" : "One client"}</option>
              <option value="folder">A device folder (site)</option>
              <option value="device">One device</option>
            </Select>
          </Field>
          {v.scope_type !== "global" && !single && (
            <Field label="Client" required>
              <LookupSelect lookup={{ path: "/clients" }} value={clientId} placeholder="Choose a client"
                onChange={(c) => { setClientId(c); setDeviceName(""); setV({ ...v, scope_id: v.scope_type === "client" ? c : null }); }} />
            </Field>
          )}
          {v.scope_type === "folder" && clientId && (
            <Field label="Folder" required>
              <FolderSelect folders={folderIndex} clientId={clientId} value={v.scope_id ? String(v.scope_id) : ""} allowEmpty emptyLabel="Choose a folder"
                onChange={(x) => setV({ ...v, scope_id: x ? Number(x) : null })} />
            </Field>
          )}
          {v.scope_type === "device" && (
            <Field label="Device" required>
              <div className="flex items-center gap-2">
                <span className="min-w-0 truncate text-[13px] text-ink-800">{v.scope_id ? deviceName || `Device ${v.scope_id}` : <span className="text-ink-500">None chosen</span>}</span>
                <Button size="sm" icon={Monitor} onClick={() => setPicking(true)}>{v.scope_id ? "Change" : "Choose"}</Button>
              </div>
            </Field>
          )}
        </div>
        <DevicePickerDialog open={picking} onClose={() => setPicking(false)} title="Choose the device" clientId={clientId ?? undefined}
          onPick={([d]) => {
            setPicking(false);
            if (d) {
              setClientId(d.client_id);
              setDeviceName(deviceLabel(d));
              setV({ ...v, scope_id: d.id });
            }
          }} />
        <Field label="SHA-256 digests" required={needsDigests} hint={needsDigests ? "Required: only these exact files." : "Empty means any file. Narrower is safer: list the exact files."}>
          <TagsInput value={v.sha256} onChange={(x) => setV({ ...v, sha256: x.map((h) => h.trim().toLowerCase()) })} placeholder="64 hexadecimal characters" />
        </Field>
        {badHash && <p className="text-[12.5px] text-red-700">Each digest must be 64 hexadecimal characters.</p>}
        <Field label="Justification" required hint="Why this is safe, for the auditor. At least 10 characters.">
          <Textarea rows={3} maxLength={2000} value={v.justification} onChange={(e) => setV({ ...v, justification: e.target.value })} />
        </Field>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Owner">
            <Select value={v.owner_id ?? ""} onChange={(e) => setV({ ...v, owner_id: e.target.value ? Number(e.target.value) : null })}>
              <option value="">No owner</option>
              {technicians.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
            </Select>
          </Field>
          <Field label="Expires" required hint="At most 90 days from today." error={v.expires_at > max ? "At most 90 days from today." : undefined}>
            <Input type="date" max={max} value={dateInput(v.expires_at)} onChange={(e) => setV({ ...v, expires_at: e.target.value })} />
          </Field>
        </div>
        <ErrorNote error={error} />
      </div>
    </Modal>
  );
}

function Exceptions() {
  const scope = useScope();
  const canEdit = useCanEdit(PERM.security);
  const { confirm, toast } = useFeedback();
  const invalidate = useInvalidate();
  const [activeOnly, setActiveOnly] = useState(true);
  const [creating, setCreating] = useState(false);
  const list = useList<JitException>(jitApi.exceptionsPath, { ...scope.query, active: activeOnly ? "true" : undefined }, { pageSize: 25 });

  const revoke = async (x: JitException) => {
    if (!(await confirm({ title: "Revoke this exception?", message: "The restriction applies again once devices receive the next policy.", confirmLabel: "Revoke", danger: true }))) return;
    try {
      await jitApi.revokeException(x.id);
      toast("Exception revoked.");
      invalidate("list", "jit");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  const columns: Column<JitException>[] = [
    {
      key: "restriction", header: "Turns off",
      cell: (x) => (
        <div className="max-w-sm min-w-44">
          <div className="font-medium text-ink-900">{RESTRICTIONS[x.restriction as ExceptionRestriction]?.label ?? sentence(x.restriction)}</div>
          <div className="text-[12.5px] text-ink-600"><PlainText value={x.justification} /></div>
        </div>
      ),
    },
    {
      key: "scope", header: "Where",
      cell: (x) => x.scope_type === "global" ? "All clients"
        : x.scope_type === "client" ? x.client_name ?? `Client #${x.scope_id}`
        : <span>{x.scope_type === "folder" ? "Folder" : "Device"}: {x.scope_name ? <PlainText value={x.scope_name} /> : `#${x.scope_id}`}{x.client_name && !scope.clientId ? <span className="text-ink-500"> ({x.client_name})</span> : null}</span>,
    },
    {
      key: "sha256", header: "For files",
      cell: (x) => (x.sha256?.length ? <div className="space-y-0.5 whitespace-nowrap">{x.sha256.map((h) => <div key={h}><Digest value={h} short /></div>)}</div> : <Badge tone="yellow"><AlertTriangle className="size-3" aria-hidden />Any file</Badge>),
    },
    { key: "owner_name", header: "Owner", wide: true, cell: (x) => x.owner_name ?? <span className="text-ink-400">—</span> },
    {
      key: "expires_at", header: "Expires",
      cell: (x) => (x.revoked_at ? <span className="text-ink-500">Revoked <When ts={x.revoked_at} /></span> : !x.active ? <span className="text-ink-500">Expired {fmtDate(x.expires_at)}</span> : fmtDate(x.expires_at)),
    },
    ...(canEdit ? [{
      key: "actions", header: "", className: "text-right",
      cell: (x: JitException) => (x.active ? <Button size="sm" variant="ghost" icon={Undo2} onClick={() => revoke(x)}>Revoke</Button> : null),
    } satisfies Column<JitException>] : []),
  ];

  return (
    <section className="mt-6">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <h2 className="flex items-center gap-1.5 text-[15px] font-semibold text-ink-900">Exceptions<HelpTip>An exception turns off one safety limit (or the VirusTotal deny threshold) in one place, until it expires. Malware found by a scan, quarantine, and blocklist entries cannot be waived.</HelpTip></h2>
        {canEdit && <Button size="sm" icon={Plus} onClick={() => setCreating(true)}>New exception</Button>}
      </div>
      <DataTable columns={columns} list={list} hideSearch toolbar={<Checkbox checked={activeOnly} onChange={setActiveOnly} label="Active only" />}
        empty={<EmptyState title="No exceptions">Every safety limit applies as configured.</EmptyState>} />
      {creating && <ExceptionDialog onClose={() => setCreating(false)} />}
    </section>
  );
}

// ---------------------------------------------------------------- page

export default function Blocklist() {
  const scope = useScope();
  // Every blocklist write needs access to all clients (the server refuses the others).
  const canSecurity = useCanEdit(PERM.security);
  const allClients = useAllClients();
  const canEdit = canSecurity && allClients;
  const { toast, confirm } = useFeedback();
  const invalidate = useInvalidate();
  const [editing, setEditing] = useState<{ profile: BlockProfile; entry: BlockEntry | null } | null>(null);
  const [profileDialog, setProfileDialog] = useState<BlockProfile | null | undefined>(undefined);
  const q = useQuery({ queryKey: jitKey("blocklist", scope.query), queryFn: () => jitApi.blocklist(withGlobal({ ...scope.query, limit: 500 })) });
  const data = q.data;

  const toggleEntry = async (e: BlockEntry, enabled: boolean) => {
    try {
      await jitApi.saveBlockEntry(e.id, { category: e.category, match: e.match, user_message: e.user_message ?? "", note: e.note ?? "", enabled });
      invalidate("jit");
    } catch (err) {
      toast(errorMessage(err), "error");
    }
  };
  const toggleProfile = async (p: BlockProfile, enabled: boolean) => {
    try {
      await jitApi.saveBlockProfile(p.id, { client_id: p.client_id, name: p.name, description: p.description ?? "", enabled });
      invalidate("jit");
    } catch (err) {
      toast(errorMessage(err), "error");
    }
  };
  const removeEntry = async (e: BlockEntry) => {
    if (!(await confirm({ title: "Delete this entry?", message: "Devices stop denying elevation for it with their next policy.", confirmLabel: "Delete", danger: true }))) return;
    try {
      await jitApi.deleteBlockEntry(e.id);
      toast("Deleted.");
      invalidate("jit");
    } catch (err) {
      toast(errorMessage(err), "error");
    }
  };

  return (
    <>
      <PageHeader icon={ShieldBan} title="Admin access blocklist" subtitle={<ScopeNote />}
        actions={canEdit && <Button variant="primary" icon={Plus} onClick={() => setProfileDialog(null)}>New profile</Button>} />
      <JitNav />
      <p className="mb-4 flex items-start gap-2 rounded-xl border border-ink-200 bg-white px-4 py-2.5 text-[13px] text-ink-700 shadow-card">
        <Ban className="mt-0.5 size-4 shrink-0 text-red-600" aria-hidden />
        <span>
          Programs on this list are never given administrator rights, including through automatic and offline rules.{" "}
          <strong className="font-semibold">They can still run as a standard user:</strong> this product does not block execution.
        </span>
      </p>
      {!canEdit && <p className="mb-3 text-[13px] text-ink-500">Changing the blocklist needs the admin access security permission and access to all clients.</p>}
      {q.isLoading ? <Loading /> : q.error ? <ErrorNote error={q.error} /> : data && (
        <div className="space-y-4">
          {data.items.length === 0 && <EmptyState icon={ShieldBan} title="No profiles" />}
          {data.items.map((p) => (
            <Card key={p.id} pad={false} help="A blocklist profile groups entries, for all clients or one client. Turning a profile off turns off all of its entries."
              title={<span className="normal-case">{p.name}{p.builtin && <span className="ml-2 font-normal text-ink-500">(built in)</span>}</span>}
              actions={
                <>
                  <span className="text-[12px] text-ink-500">{p.client_name ?? "All clients"}</span>
                  <Switch checked={p.enabled} disabled={!canEdit} onChange={(x) => toggleProfile(p, x)} label={<span className="text-[12.5px]">{p.enabled ? "On" : "Off"}<span className="sr-only"> (profile {p.name})</span></span>} />
                  {canEdit && <Button size="sm" variant="ghost" icon={Pencil} aria-label={`Edit ${p.name}`} onClick={() => setProfileDialog(p)} />}
                  {canEdit && <Button size="sm" icon={Plus} onClick={() => setEditing({ profile: p, entry: null })}>Add entry</Button>}
                </>
              }>
              {p.description && <p className="border-b border-ink-100 px-4 py-2 text-[13px] text-ink-600"><PlainText value={p.description} /></p>}
              {p.entries.length === 0 ? <p className="px-4 py-3 text-[13px] text-ink-500">No entries.</p> : (
                <ul className="divide-y divide-ink-100">
                  {p.entries.map((e) => (
                    <li key={e.id} className={cx("grid gap-x-4 gap-y-1.5 px-4 py-3 text-[13px] md:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto]", !e.enabled && "bg-ink-50/60")}>
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5 font-medium text-ink-900">
                          {CATEGORY_LABELS[e.category] ?? sentence(e.category)}
                          {!e.enabled && <span className="font-normal text-ink-500">(off)</span>}
                        </div>
                        <EntryMatch e={e} />
                      </div>
                      <div className="min-w-0 text-[12.5px] text-ink-700">
                        {e.placeholder && <div className="mb-1"><Badge tone="yellow"><AlertTriangle className="size-3" aria-hidden />Placeholder: review before relying on it</Badge></div>}
                        {e.note ? <div><span className="text-ink-500">Why: </span><PlainText value={e.note} /></div> : <div className="text-ink-500">No reason recorded.</div>}
                        {e.user_message && <div><span className="text-ink-500">The user sees: </span><PlainText value={e.user_message} /></div>}
                      </div>
                      <div className="flex items-start gap-1 whitespace-nowrap">
                        <Switch checked={e.enabled} disabled={!canEdit} onChange={(x) => toggleEntry(e, x)} label={<span className="text-[12.5px]">{e.enabled ? "On" : "Off"}<span className="sr-only">: {entryName(e)} in {p.name}</span></span>} />
                        {canEdit && <Button size="sm" variant="ghost" icon={Pencil} aria-label={`Edit ${entryName(e)}`} onClick={() => setEditing({ profile: p, entry: e })} />}
                        {canEdit && <Button size="sm" variant="ghost" icon={Trash2} aria-label={`Delete ${entryName(e)}`} onClick={() => removeEntry(e)} />}
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </Card>
          ))}
          {(data.blocked_digests?.length ?? 0) > 0 && (
            <Card title="Blocked in an emergency" pad={false} help="Files blocked by SHA-256 with Emergency controls. They are denied elevation like blocklist entries.">
              <p className="flex items-start gap-2 border-b border-red-100 bg-red-50 px-4 py-2 text-[13px] text-red-900">
                <Ban className="mt-0.5 size-4 shrink-0" aria-hidden />
                <span><strong className="font-semibold">These blocks cannot be lifted from the portal.</strong> The files below are never given administrator rights.</span>
              </p>
              <ul className="divide-y divide-ink-100">
                {data.blocked_digests!.map((b) => (
                  <li key={b.id} className="min-w-0 px-4 py-2.5 text-[13px]">
                    <div className="min-w-0 break-all"><Digest value={b.sha256} /></div>
                    <div className="text-[12.5px] text-ink-600">
                      {b.reason && <><PlainText value={b.reason} /> · </>}{b.created_by_name ?? "Someone"} · <When ts={b.created_at} />
                    </div>
                  </li>
                ))}
              </ul>
            </Card>
          )}
        </div>
      )}
      <Exceptions />
      {editing && <EntryDialog entry={editing.entry} profile={editing.profile} onClose={() => setEditing(null)} />}
      {profileDialog !== undefined && <ProfileDialog profile={profileDialog} onClose={() => setProfileDialog(undefined)} />}
    </>
  );
}
