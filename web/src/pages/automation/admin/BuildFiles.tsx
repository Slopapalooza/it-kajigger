// Published build files and their signatures: every file this server hands out (agent, tray helper, ITKJ Remote, and
// ITKJ Remote Viewer), who signed it, and the action to sign one that is not signed yet.
import { useQuery } from "@tanstack/react-query";
import { PackageOpen, Signature, Trash2 } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { Badge, Button, Card, EmptyState, ErrorNote, IconButton, Loading, Tooltip, useFeedback } from "@/components/ui";
import { api, errorMessage, type List } from "@/lib/api";
import { fmtBytes, fmtDateTime, timeAgo, titleCase } from "@/lib/format";
import { useInvalidate, useScope } from "@/lib/scope";
import { CopyButton } from "../shared";

/** What the server knows about a build's Authenticode signature. `source` says who signed: this server, or whoever signed the file before it was uploaded. */
export type BuildSignature = {
  signed: boolean; source?: "server" | "upload"; subject?: string | null; sha256?: string | null; timestamped?: boolean; signed_at?: string | null;
  /** ITKJ Remote setup files: the programs inside that this server signed, and those that arrived signed by their own publisher. */
  programs?: string[]; programs_kept?: string[];
};
export type BuildComponent = "agent" | "tray" | "remote" | "viewer" | "jit_broker" | "jit_ui" | "jit_credprov" | "jit_elevprov";
export type BuildFile = {
  id: number; version: string; os: string; arch: string; component: BuildComponent; sha256: string; size: number; active: boolean; created_at: string;
  signature?: BuildSignature | null;
};
/** What an upload answers with, beyond the build itself. */
export type Published = { signature?: BuildSignature | null; signing_note?: string };

export const COMPONENT_LABEL: Record<string, string> = {
  agent: "Agent", tray: "Tray helper", remote: "ITKJ Remote", viewer: "ITKJ Remote Viewer",
  jit_broker: "Admin access broker", jit_ui: "Admin access user interface", jit_credprov: "Admin access Credential Provider",
  jit_elevprov: "Admin access elevation provider",
};
/** Rows shown before "Show all": the newest uploads, which is what signing questions are usually about. */
const FIRST_ROWS = 15;

/** The publisher's name from a certificate subject such as "CN=Example MSP Code Signing,O=Example MSP". */
export function publisherName(subject: string | null | undefined): string {
  if (!subject) return "an unknown publisher";
  // The common name runs to the next unescaped comma (a comma inside a name is written "\,").
  const m = /(?:^|,)\s*CN=((?:\\.|[^,\\])+)/i.exec(subject);
  return m ? m[1]!.replace(/\\(.)/g, "$1").trim() : subject;
}

/** The words to add to "Build uploaded" for what happened to the file's signature. */
export function signedSuffix(res: Published | null | undefined): string {
  if (!res?.signature?.signed) return "";
  return res.signature.source === "server" ? " and signed" : "; its signature was kept";
}

function SignatureCell({ build, signing, onSign }: { build: BuildFile; signing: boolean; onSign: () => void }) {
  const sig = build.signature;
  if (!sig?.signed) {
    return (
      <div className="flex flex-wrap items-center gap-2">
        <Badge>Not signed</Badge>
        {build.os === "windows"
          ? <Button size="sm" icon={Signature} loading={signing} onClick={onSign}>Sign</Button>
          : <span className="text-xs text-ink-400">Only Windows builds are signed</span>}
      </div>
    );
  }
  const byServer = sig.source === "server";
  return (
    <div className="min-w-0">
      <div className="flex flex-wrap items-center gap-1.5">
        <Badge tone={byServer ? "green" : "blue"} dot>{byServer ? "Signed by this server" : "Signed before upload"}</Badge>
        {sig.timestamped ? <Badge>Timestamped</Badge> : <Tooltip content="Without a timestamp the signature stops verifying when the certificate expires."><span><Badge tone="yellow">No timestamp</Badge></span></Tooltip>}
        {sig.programs && (
          <Tooltip content={<span className="break-all">
            {sig.programs.length > 0 ? `Signed by this server: ${sig.programs.join(", ")}.` : "No unsigned programs inside."}
            {sig.programs_kept?.length ? ` Kept with their own publisher's signature: ${sig.programs_kept.join(", ")}.` : ""}
          </span>}>
            <span><Badge>{sig.programs.length} {sig.programs.length === 1 ? "program" : "programs"} inside signed</Badge></span>
          </Tooltip>
        )}
      </div>
      <Tooltip content={<span className="break-all">{sig.subject}{sig.sha256 ? ` · certificate ${sig.sha256.slice(0, 16)}…` : ""}</span>}>
        <div className="mt-0.5 max-w-64 truncate text-xs text-ink-500">{publisherName(sig.subject)}</div>
      </Tooltip>
    </div>
  );
}

/**
 * Every published file with its signature. Agent and tray builds are uploaded and deleted on the Agent updates page,
 * where deleting one also ends its rollout; ITKJ Remote builds are uploaded on the Remote access page and deleted here.
 */
export function BuildFilesCard() {
  const scope = useScope();
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const files = useQuery({ queryKey: ["list", "/rmm/agent-releases"], queryFn: () => api.get<List<BuildFile>>("/rmm/agent-releases") });
  const [signingId, setSigningId] = useState<number | null>(null);
  const [all, setAll] = useState(false);
  const builds = files.data?.items ?? [];
  const shown = all ? builds : builds.slice(0, FIRST_ROWS);
  const refresh = () => invalidate("list", "rmm-signing", "rmm-remote-settings", "rmm-remote-viewer", "rmm-agent-updates");

  const sign = async (b: BuildFile) => {
    setSigningId(b.id);
    try {
      const res = await api.post<BuildFile & { signing_note?: string }>(`/rmm/agent-releases/${b.id}/sign`);
      toast(`${COMPONENT_LABEL[b.component] ?? b.component} ${b.version} signed as ${publisherName(res.signature?.subject)}`);
      if (res.signing_note) toast(res.signing_note, "info");
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setSigningId(null);
      refresh(); // also after a refusal: the server may have learned that the build was signed all along
    }
  };

  const remove = async (b: BuildFile) => {
    if (!(await confirm({
      title: `Delete ${COMPONENT_LABEL[b.component] ?? b.component} ${b.version}?`,
      message: b.component === "remote" && b.active
        ? "The file is removed from the server, and the most recently uploaded build that remains for the platform, if there is one, becomes the published one. Devices that installed this build go back to that one; this entry stays, marked inactive, so they are allowed to. Delete it again once they have."
        : "The file is removed from the server. The most recently uploaded build that remains for the platform, if there is one, becomes the published one.",
      confirmLabel: "Delete build", danger: true,
    }))) return;
    try {
      const res = await api.del<{ withdrawn?: boolean }>(`/rmm/agent-releases/${b.id}`);
      toast(res?.withdrawn ? "Build withdrawn: devices that have it go back to the build that remains" : "Build deleted");
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      refresh();
    }
  };

  return (
    <Card title="Published files" pad={false}>
      {files.error ? <div className="p-4"><ErrorNote error={files.error} /></div> : files.isLoading ? <Loading /> : builds.length === 0 ? (
        <EmptyState icon={PackageOpen} title="Nothing is published yet">
          Agent and tray builds are uploaded under Agent updates, ITKJ Remote and its viewer under Remote access.
        </EmptyState>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-[13.5px]">
            <thead>
              <tr className="border-b border-ink-100 bg-ink-50/60 text-[11px] font-semibold tracking-wider whitespace-nowrap text-ink-500 uppercase">
                <th className="px-4 py-2">Component</th><th className="px-3 py-2">Version</th><th className="hidden px-3 py-2 xl:table-cell">Platform</th><th className="hidden px-3 py-2 text-right xl:table-cell">Size</th>
                <th className="hidden px-3 py-2 2xl:table-cell">SHA-256</th><th className="px-3 py-2">Signature</th><th className="px-3 py-2 max-sm:hidden">Uploaded</th><th className="w-12 px-3 py-2" />
              </tr>
            </thead>
            <tbody>
              {shown.map((b) => (
                <tr key={b.id} className="border-b border-ink-100 last:border-0">
                  <td className="px-4 py-2.5 font-medium whitespace-nowrap text-ink-900">{COMPONENT_LABEL[b.component] ?? b.component}{!b.active && <Badge className="ml-2">Inactive</Badge>}</td>
                  <td className="px-3 py-2.5 font-mono text-[13px] whitespace-nowrap">{b.version}</td>
                  <td className="hidden px-3 py-2.5 whitespace-nowrap xl:table-cell">{titleCase(b.os)} {b.arch === "x86_64" ? "x64" : "ARM64"}</td>
                  <td className="hidden px-3 py-2.5 text-right whitespace-nowrap tabular-nums xl:table-cell">{fmtBytes(b.size)}</td>
                  <td className="hidden px-3 py-2.5 2xl:table-cell">
                    <span className="inline-flex items-center gap-1.5">
                      <Tooltip content={b.sha256}><code className="font-mono text-[12px] text-ink-600">{b.sha256.slice(0, 12)}…</code></Tooltip>
                      <CopyButton text={b.sha256} variant="ghost" />
                    </span>
                  </td>
                  <td className="px-3 py-2.5"><SignatureCell build={b} signing={signingId === b.id} onSign={() => void sign(b)} /></td>
                  <td className="px-3 py-2.5 whitespace-nowrap text-ink-600 max-sm:hidden"><Tooltip content={fmtDateTime(b.created_at)}><span>{timeAgo(b.created_at)}</span></Tooltip></td>
                  <td className="px-3 py-2.5 text-right">
                    {(b.component === "remote" || b.component === "viewer") && <IconButton size="sm" label="Delete build" icon={Trash2} onClick={() => void remove(b)} />}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {builds.length > FIRST_ROWS && (
            <div className="border-t border-ink-100 px-4 py-2 text-center">
              <Button size="sm" variant="ghost" onClick={() => setAll(!all)}>{all ? `Show the newest ${FIRST_ROWS}` : `Show all ${builds.length} files`}</Button>
            </div>
          )}
        </div>
      )}
      <p className="border-t border-ink-100 bg-ink-50/50 px-4 py-2 text-[12px] text-ink-500">
        Agent, tray, and admin access builds are uploaded and deleted under{" "}
        <Link to={scope.to("/admin/agent-updates")} className="font-medium text-brand-700 hover:underline">Agent updates</Link>, ITKJ Remote and its viewer are uploaded under{" "}
        <Link to={scope.to("/admin/remote-access")} className="font-medium text-brand-700 hover:underline">Remote access</Link>.
      </p>
    </Card>
  );
}
