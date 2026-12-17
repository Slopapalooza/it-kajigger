// Pieces the file library's pages share: the file's settings form, and how signatures, VirusTotal answers, device
// counts, and uses are shown.
import { useQuery } from "@tanstack/react-query";
import { CalendarClock, ExternalLink, Loader2, SlidersHorizontal, SquareTerminal } from "lucide-react";
import { useId, type ReactNode } from "react";
import { Link } from "react-router";
import { Badge, cx, Dot, Field, HelpTip, Input, Switch, Textarea, Tooltip, type Tone } from "@/components/ui";
import { api, type List } from "@/lib/api";
import { fmtDateTime, plural } from "@/lib/format";
import {
  cleanFileName, fileNameProblem, folderPathProblem, withoutExtension, type LibraryFile, type LibraryUnpack, type LibraryUse, type LibraryVersion,
  type LibraryVirusTotal,
} from "@/lib/library";
import { useMode, useScope, type Client } from "@/lib/scope";
import { virusTotalUrl } from "@/pages/jit/reputation";
import { publisherName } from "../admin/BuildFiles";
import { ClientChecklist } from "../admin/Users";
import { Segmented } from "../shared";

// ---------------------------------------------------------------- the file's settings

export type FileForm = {
  name: string; file_name: string; description: string; all_clients: boolean; client_ids: number[]; hidden: boolean; unpack: LibraryUnpack; unpack_path: string;
};

export const blankForm = (clientId?: number): FileForm => ({
  name: "", file_name: "", description: "", all_clients: !clientId, client_ids: clientId ? [clientId] : [], hidden: false, unpack: "none", unpack_path: "",
});

export const formOf = (f: LibraryFile): FileForm => ({
  name: f.name, file_name: f.file_name, description: f.description ?? "", all_clients: f.all_clients, client_ids: f.clients.map((c) => c.id), hidden: f.hidden,
  unpack: f.unpack, unpack_path: f.unpack_path ?? "",
});

/** The name a file gets on devices when nobody typed one: the picked file's name, or its folder for an unpacked zip. */
export const defaultFileName = (picked: string, unpack: LibraryUnpack) => cleanFileName(unpack === "none" ? picked : withoutExtension(picked));

export type FormProblems = Partial<Record<"name" | "file_name" | "clients" | "unpack_path", string>>;

export function formProblems(f: FileForm, zip: boolean, single: boolean): FormProblems {
  const out: FormProblems = {};
  if (!f.name.trim()) out.name = "Give the file a name.";
  const fn = fileNameProblem(f.file_name);
  if (fn) out.file_name = fn;
  if (!single && !f.all_clients && f.client_ids.length === 0) out.clients = "Choose at least one client, or make it available to all clients.";
  if (zip && f.unpack === "folder") {
    const p = folderPathProblem(f.unpack_path);
    if (p) out.unpack_path = p;
  }
  return out;
}

/** The fields `POST /rmm/library` and `PATCH /rmm/library/{id}` take. */
export function formPayload(f: FileForm, zip: boolean, single: boolean) {
  const unpack = zip ? f.unpack : "none";
  const all = single || f.all_clients;
  return {
    name: f.name.trim(), file_name: f.file_name, description: f.description.trim(), all_clients: all, client_ids: all ? [] : f.client_ids,
    hidden: f.hidden, unpack, unpack_path: unpack === "folder" ? f.unpack_path.trim() : null,
  };
}

export function useClientList(enabled = true) {
  return useQuery({
    queryKey: ["list", "/clients/", "all"],
    queryFn: () => api.get<List<Client>>("/clients/", { limit: 500, sort: "name" }),
    enabled,
    staleTime: 30_000,
  });
}

/** Radio choices as rows with a line of explanation each. */
export function RadioCards<T extends string>({ value, onChange, options, label, disabled }: {
  value: T; onChange: (v: T) => void; options: { value: T; label: string; help: ReactNode }[]; label: string; disabled?: boolean;
}) {
  const name = useId();
  return (
    <div role="radiogroup" aria-label={label} className="space-y-1.5">
      {options.map((o) => {
        const on = o.value === value;
        return (
          <label
            key={o.value}
            className={cx(
              "relative flex items-start gap-2.5 rounded-lg border px-3 py-2 transition-colors",
              disabled ? "cursor-default opacity-70" : "cursor-pointer",
              on ? "border-brand-300 bg-brand-50/60" : "border-ink-200 bg-white hover:bg-ink-50",
            )}
          >
            <input type="radio" name={name} className="sr-only" checked={on} disabled={disabled} onChange={() => onChange(o.value)} />
            <span className={cx("mt-0.5 flex size-4 shrink-0 items-center justify-center rounded-full border", on ? "border-brand-600" : "border-ink-300 bg-white")}>
              {on && <span className="size-2 rounded-full bg-brand-600" />}
            </span>
            <span className="min-w-0">
              <span className="block text-sm font-medium text-ink-900">{o.label}</span>
              <span className="block text-[12.5px] text-ink-500">{o.help}</span>
            </span>
          </label>
        );
      })}
    </div>
  );
}

export const PATH_HINT = <>A folder on a local drive, such as <code className="font-mono">C:\Tools\Scanner</code>, or one that starts with <code className="font-mono">%ProgramData%</code>, <code className="font-mono">%ProgramFiles%</code>, or <code className="font-mono">%SystemDrive%</code>.</>;

export const HIDDEN_HELP = "Only SYSTEM and Administrators can read it on devices. Scripts that run as the signed-in user cannot use it. For files that hold a license key or a password.";

/**
 * Name, name on the device, description, which clients get it, Hidden from users, and for a zip what devices do with
 * it. `onUnpack` lets the upload dialog follow the choice with the default name.
 */
export function FileFields({ form, set, zip, problems, editing, onUnpack, autoFocus }: {
  form: FileForm; set: (patch: Partial<FileForm>) => void; zip: boolean; problems: FormProblems;
  /** The file as saved, when editing: narrowing its clients gets a warning. */
  editing?: LibraryFile; onUnpack?: (u: LibraryUnpack) => void; autoFocus?: boolean;
}) {
  const { single } = useMode();
  const clients = useClientList(!single);
  const narrowing = !!editing && !form.all_clients && (editing.all_clients || editing.clients.some((c) => !form.client_ids.includes(c.id)));
  const nameLabel = form.unpack === "library" && zip ? "Folder name on the device" : form.unpack === "folder" && zip ? "Name in the library" : "File name on the device";
  const nameHint = form.unpack === "library" && zip
    ? <>Devices unpack the zip into <code className="font-mono">Library\{form.file_name || "…"}</code> in the IT folder.</>
    : form.unpack === "folder" && zip
      ? "Unique in the library. Devices put the content in the folder above."
      : <>Devices keep it as <code className="font-mono">Library\{form.file_name || "…"}</code> in the IT folder. Scripts get the full path.</>;
  return (
    <div className="space-y-4">
      <Field label="Name" required error={problems.name}>
        <Input value={form.name} maxLength={200} placeholder="Scanner driver" autoFocus={autoFocus} onChange={(e) => set({ name: e.target.value })} />
      </Field>
      {zip && (
        <div>
          <div className="mb-1 text-[13px] font-medium text-ink-700">On devices</div>
          <RadioCards<LibraryUnpack>
            label="On devices"
            value={form.unpack}
            onChange={(unpack) => { set({ unpack }); onUnpack?.(unpack); }}
            options={[
              { value: "none", label: "Keep the zip", help: "Devices keep the .zip file as it is." },
              { value: "library", label: "Unpack it into the library", help: "Devices unpack it into a folder of its own in the IT folder's Library." },
              { value: "folder", label: "Unpack it into another folder", help: "For a tool that has to be in a particular place." },
            ]}
          />
          {form.unpack === "folder" && (
            <Field label="Folder on devices" required className="mt-3" error={problems.unpack_path}
              hint={<>{PATH_HINT} Not inside the library. Devices unpack only into a folder that does not exist yet, and replace all of it with each new version.</>}>
              <Input className="font-mono" value={form.unpack_path} placeholder="%ProgramFiles%\Scanner tools" onChange={(e) => set({ unpack_path: e.target.value })} />
            </Field>
          )}
          {form.unpack !== "none" && <p className="mt-2 text-[12.5px] text-ink-500">Later versions must be zip files too. Script variables get the folder's path.</p>}
        </div>
      )}
      <Field label={nameLabel} required error={problems.file_name} hint={nameHint}>
        <Input className="font-mono" value={form.file_name} maxLength={120} placeholder="setup.exe" onChange={(e) => set({ file_name: e.target.value })} />
      </Field>
      <Field label="Description">
        <Textarea rows={2} value={form.description} placeholder="What it is and when to use it." onChange={(e) => set({ description: e.target.value })} />
      </Field>
      {!single && (
        <Field label="Available to" error={problems.clients}
          hint={narrowing ? "Devices of clients you take out delete the file at their next sync." : form.all_clients ? "Devices of every client can get it, including clients added later." : "Devices of other clients never get it."}>
          <div className="space-y-2">
            <Segmented<"all" | "chosen">
              label="Available to"
              value={form.all_clients ? "all" : "chosen"}
              onChange={(v) => set({ all_clients: v === "all" })}
              options={[{ value: "all", label: "All clients" }, { value: "chosen", label: "Chosen clients" }]}
            />
            {!form.all_clients && (clients.isLoading
              ? <p className="text-[13px] text-ink-500">Loading clients…</p>
              : <ClientChecklist clients={clients.data?.items ?? []} value={form.client_ids} onChange={(client_ids) => set({ client_ids })} />)}
          </div>
        </Field>
      )}
      <div className="space-y-1">
        <Switch checked={form.hidden} onChange={(hidden) => set({ hidden })} label="Hidden from users" />
        <p className="pl-11 text-[12.5px] text-ink-500">{HIDDEN_HELP}</p>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- display

/** The Authenticode signature the first device that checked a version reported. */
export function SignatureText({ v }: { v: LibraryVersion }) {
  if (v.zip) return <Tooltip content="A zip archive has no signature of its own."><span className="text-ink-400">Archive</span></Tooltip>;
  const s = v.signature;
  if (!s) return <Tooltip content="The first device that checks this version reports its signature."><span className="text-ink-400">Not checked yet</span></Tooltip>;
  const who = publisherName(s.signer);
  const [text, verdict, tone]: [string, string, Tone] = s.status === "valid" ? [`Signed by ${who}`, "(valid)", "green"]
    : s.status === "untrusted" ? [`Signed by ${who}`, "(not trusted)", "yellow"]
    : s.status === "invalid" ? ["Signature not valid", "", "red"]
    : ["Not signed", "", "gray"];
  const color = { green: "text-emerald-700", yellow: "text-amber-700", red: "text-red-700" }[tone as string] ?? "text-ink-500";
  const from = [s.signer && s.status !== "unsigned" ? s.signer : null, s.device_name ? `Reported by ${s.device_name}${s.reported_at ? `, ${fmtDateTime(s.reported_at)}` : ""}` : null].filter(Boolean);
  const body = (
    <span className="inline-flex max-w-60 items-start gap-1.5 text-[13px]">
      <Dot tone={tone} className="mt-1" />
      <span className={tone === "gray" ? "text-ink-600" : tone === "red" ? "text-red-700" : "text-ink-800"}>
        {text}{verdict && <> <span className={color}>{verdict}</span></>}
      </span>
    </span>
  );
  return from.length ? <Tooltip content={<span className="break-words">{from.join(" · ")}</span>}>{body}</Tooltip> : body;
}

const VT_REASONS: Record<string, string> = {
  rate_limited: "The lookup quota is used up for now.",
  invalid_key: "VirusTotal refused the API key.",
  timeout: "VirusTotal did not answer in time.",
};

/** The VirusTotal answer for a version, or nothing when no VirusTotal key is set. */
export function VirusTotalText({ vt, sha256 }: { vt: LibraryVirusTotal | null; sha256: string }) {
  if (!vt) return null;
  const url = virusTotalUrl(sha256);
  const link = url && (vt.state === "found" || vt.state === "not_found") ? (
    <a href={url} target="_blank" rel="noopener noreferrer" className="ml-1 inline-flex text-ink-400 hover:text-brand-700" aria-label="Open the report on VirusTotal">
      <ExternalLink className="size-3.5" />
    </a>
  ) : null;
  const checked = vt.fetched_at ? `Checked ${fmtDateTime(vt.fetched_at)}` : undefined;
  switch (vt.state) {
    case "pending":
      return <span className="inline-flex items-center gap-1 whitespace-nowrap text-ink-500"><Loader2 className="size-3.5 animate-spin" aria-hidden />Looking up…</span>;
    case "not_found":
      return (
        <span className="inline-flex items-center whitespace-nowrap text-ink-600">
          Not seen by VirusTotal<HelpTip className="ml-1">VirusTotal has no report for this SHA-256. That is not the same as clean. {checked}</HelpTip>{link}
        </span>
      );
    case "unavailable":
      return (
        <Tooltip content={<>{VT_REASONS[vt.reason ?? ""] ?? "The lookup failed."} {checked}</>}>
          <span className="whitespace-nowrap text-amber-700">Lookup failed</span>
        </Tooltip>
      );
    default: {
      const n = (vt.malicious ?? 0) + (vt.suspicious ?? 0);
      const flagged = vt.flagged || n > 0;
      return (
        <span className="inline-flex items-center whitespace-nowrap">
          <Tooltip content={<>{vt.malicious ?? 0} malicious, {vt.suspicious ?? 0} suspicious, {(vt.harmless ?? 0) + (vt.undetected ?? 0)} with no detection. {checked}</>}>
            <span className={flagged ? "font-medium text-red-700" : "text-emerald-700"}>{flagged ? `${plural(n, "engine")} flag${n === 1 ? "s" : ""} it` : "No detections"}</span>
          </Tooltip>
          {link}
        </span>
      );
    }
  }
}

/** Devices that have the current version, are still waiting for it, and failed. */
export function DeviceCounts({ d }: { d: LibraryFile["devices"] }) {
  const present = d?.present ?? 0;
  const pending = d?.pending ?? 0;
  const failed = d?.failed ?? 0;
  if (!present && !pending && !failed) return <span className="text-ink-300">None</span>;
  return (
    <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[13px] whitespace-nowrap">
      <Tooltip content="Have the current version"><span className="text-ink-800 tabular-nums">{present} present</span></Tooltip>
      {pending > 0 && <Tooltip content="Waiting, downloading, on an older version, or offline"><span className="text-ink-500 tabular-nums">{pending} pending</span></Tooltip>}
      {failed > 0 && <Badge tone="red">{failed} failed</Badge>}
    </span>
  );
}

/** A device's state for a file, as its agent reported it. */
export const DEVICE_STATE: Record<string, { label: string; tone: Tone }> = {
  present: { label: "Present", tone: "green" },
  pending: { label: "Pending", tone: "gray" },
  waiting: { label: "Waiting", tone: "gray" },
  downloading: { label: "Downloading", tone: "blue" },
  failed: { label: "Failed", tone: "red" },
};

export function DeviceState({ state }: { state: string | null }) {
  if (!state) return <Badge>Not reported yet</Badge>;
  const s = DEVICE_STATE[state] ?? { label: state, tone: "gray" as Tone };
  return <Badge tone={s.tone} dot>{s.label}</Badge>;
}

const USE_KIND: Record<LibraryUse["kind"], { label: string; icon: typeof SlidersHorizontal }> = {
  policy: { label: "Policy", icon: SlidersHorizontal },
  script: { label: "Script", icon: SquareTerminal },
  task: { label: "Scheduled task", icon: CalendarClock },
};

/** Policies, scripts, and scheduled tasks that name a file, each linking to its page. */
export function UsedByList({ items, empty = "Nothing uses it yet." }: { items: LibraryUse[]; empty?: ReactNode }) {
  const scope = useScope();
  if (!items.length) return <p className="text-[13px] text-ink-500">{empty}</p>;
  const href = (u: LibraryUse) => (u.kind === "policy" ? scope.to(`/policies/${u.id}?section=files`) : u.kind === "script" ? scope.to(`/scripts/${u.id}`) : scope.to("/tasks"));
  return (
    <ul className="divide-y divide-ink-100">
      {items.map((u) => {
        const k = USE_KIND[u.kind] ?? USE_KIND.policy;
        return (
          <li key={`${u.kind}-${u.id}`} className="flex items-start gap-2.5 py-2 text-[13px] first:pt-0 last:pb-0">
            <k.icon className="mt-0.5 size-4 shrink-0 text-ink-400" aria-hidden />
            <span className="min-w-0">
              <Link to={href(u)} className="font-medium text-ink-900 hover:text-brand-700">{u.name}</Link>
              <span className="block text-[12px] text-ink-500">{k.label}{u.detail ? ` · ${u.detail}` : ""}</span>
            </span>
          </li>
        );
      })}
    </ul>
  );
}
