// Upload to the file library: a new file, or a new version of one. The file goes up in chunks (docs/api/rmm.md,
// "File library"), so a dropped connection resumes where the server is, and a large file never sits in memory.
import { FileUp, RotateCw, Upload, X } from "lucide-react";
import { useEffect, useRef, useState, type DragEvent } from "react";
import { Button, Checkbox, cx, ErrorNote, Field, Input, Modal, useFeedback } from "@/components/ui";
import { api, ApiError, errorMessage } from "@/lib/api";
import { fmtBytes } from "@/lib/format";
import {
  cancelUpload, errorData, errorIs, isAbort, isZipName, MAX_LIBRARY_BYTES, SHA256, sendChunks, startUpload, uploadStatus, withoutExtension,
  type LibraryFile, type LibraryFileDetail, type LibraryUnpack, type LibraryVersion, type LibraryVirusTotal, type UploadSession,
} from "@/lib/library";
import { useMode, useScope } from "@/lib/scope";
import { blankForm, defaultFileName, FileFields, formPayload, formProblems, type FileForm } from "./parts";

type Phase = "form" | "sending" | "failed" | "saving";

/** How many engines a VirusTotal answer has flagging a file. */
export const flaggedCount = (vt: LibraryVirusTotal | null | undefined) => (vt ? (vt.malicious ?? 0) + (vt.suspicious ?? 0) : 0);

export function UploadDialog({ open, onClose, target, onDone }: {
  open: boolean; onClose: () => void;
  /** The file to add a version to; without one, the upload makes a new file. */
  target?: LibraryFileDetail | null;
  onDone: (result: { file?: LibraryFile; version?: LibraryVersion }) => void;
}) {
  const scope = useScope();
  const { single } = useMode();
  const { toast, confirm } = useFeedback();
  const inputRef = useRef<HTMLInputElement>(null);
  const session = useRef<UploadSession | null>(null);
  const abort = useRef<AbortController | null>(null);
  const [picked, setPicked] = useState<File | null>(null);
  const [form, setForm] = useState<FileForm>(blankForm());
  const [touched, setTouched] = useState({ name: false, file_name: false });
  const [expected, setExpected] = useState("");
  const [note, setNote] = useState("");
  const [makeCurrent, setMakeCurrent] = useState(true);
  const [phase, setPhase] = useState<Phase>("form");
  const [received, setReceived] = useState(0);
  const [error, setError] = useState<unknown>(null);
  const [showErrors, setShowErrors] = useState(false);
  const [dragging, setDragging] = useState(false);
  const errorRef = useRef<HTMLDivElement>(null);

  // The dialog's body scrolls; a refusal from the server is shown below the fields, so bring it into view.
  useEffect(() => {
    if (error) errorRef.current?.scrollIntoView({ block: "nearest", behavior: "smooth" });
  }, [error]);

  useEffect(() => {
    if (!open) return;
    session.current = null;
    abort.current = null;
    setPicked(null);
    setForm(blankForm(scope.clientId));
    setTouched({ name: false, file_name: false });
    setExpected("");
    setNote("");
    setMakeCurrent(true);
    setPhase("form");
    setReceived(0);
    setError(null);
    setShowErrors(false);
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps

  // Leaving the page mid-upload stops it, and the server discards what it has.
  useEffect(() => () => {
    abort.current?.abort();
    if (session.current) void cancelUpload(session.current.id);
  }, []);

  const isVersion = !!target;
  const zip = !!picked && isZipName(picked.name);
  const problems = isVersion ? {} : formProblems(form, zip, single);
  const shaProblem = expected.trim() && !SHA256.test(expected.trim()) ? "A SHA-256 is 64 hexadecimal characters." : null;
  const busy = phase === "sending" || phase === "saving" || phase === "failed";

  const dropSession = () => {
    if (session.current) void cancelUpload(session.current.id);
    session.current = null;
    setReceived(0);
  };

  const pick = (file: File | undefined) => {
    if (!file || busy) return;
    if (file.size > MAX_LIBRARY_BYTES) {
      setError(new Error(`${file.name} is ${fmtBytes(file.size)}. The library takes files up to 4 GiB.`));
      return;
    }
    dropSession();
    setError(null);
    setPicked(file);
    if (!isVersion) {
      const unpack: LibraryUnpack = isZipName(file.name) ? form.unpack : "none";
      setForm((f) => ({
        ...f, unpack,
        name: touched.name && f.name.trim() ? f.name : withoutExtension(file.name),
        file_name: touched.file_name && f.file_name ? f.file_name : defaultFileName(file.name, unpack),
      }));
    }
  };

  const set = (patch: Partial<FileForm>) => {
    setForm((f) => ({ ...f, ...patch }));
    if ("name" in patch) setTouched((t) => ({ ...t, name: true }));
    if ("file_name" in patch) setTouched((t) => ({ ...t, file_name: true }));
  };

  /** Creates the file or the version from the finished upload. */
  const save = async (uploadId: string, confirmFlagged: boolean): Promise<void> => {
    if (!target) {
      const file = await api.post<LibraryFile>("/rmm/library", {
        upload_id: uploadId, ...formPayload(form, zip, single), ...(confirmFlagged ? { confirm_flagged: true } : {}),
      });
      toast(`${file.name ?? form.name.trim()} uploaded`);
      onDone({ file });
      return;
    }
    const version = await api.post<LibraryVersion>(`/rmm/library/${target.id}/versions`, {
      upload_id: uploadId, note: note.trim() || undefined, make_current: makeCurrent, ...(confirmFlagged ? { confirm_flagged: true } : {}),
    });
    toast(`${version.version ? `Version ${version.version}` : "New version"} uploaded${makeCurrent ? " and made current" : ""}`);
    onDone({ version });
  };

  const run = async () => {
    setShowErrors(true);
    if (!picked) return setError(new Error("Choose a file to upload."));
    if (Object.keys(problems).length) return setError(new Error("Fix the highlighted fields first."));
    if (shaProblem) return setError(new Error(shaProblem));
    const ctrl = new AbortController();
    abort.current = ctrl;
    setError(null);
    // Sending: start (or pick up) the upload and send what the server does not have yet.
    try {
      if (session.current && !(await uploadStatus(session.current.id).then((st) => {
        if (st && session.current) session.current.received = Number(st.received) || 0;
        return !!st;
      }))) session.current = null;
      if (!session.current) {
        setPhase("sending");
        setReceived(0);
        session.current = await startUpload(picked, expected.trim() || undefined);
      }
      const s = session.current;
      setReceived(s.received);
      if (s.received < picked.size) {
        setPhase("sending");
        await sendChunks(picked, s, setReceived, ctrl.signal);
      }
    } catch (e) {
      if (isAbort(e)) return;
      // Refused at the start (too large, no room on the server): nothing to resume.
      if (!session.current) setPhase("form");
      else setPhase("failed");
      setError(new Error(errorMessage(e)));
      return;
    }
    // Saving: the server checks the whole file (size, SHA-256, a zip's entries) and makes the file or version.
    setPhase("saving");
    let confirmFlagged = false;
    for (;;) {
      try {
        await save(session.current!.id, confirmFlagged);
        session.current = null;
        setPhase("form");
        onClose();
        return;
      } catch (e) {
        // VirusTotal flags it: the server keeps the upload until the technician decides.
        if ((!isVersion || makeCurrent) && !confirmFlagged && errorIs(e, "Flagged")) {
          const n = flaggedCount(errorData<LibraryVirusTotal>(e, "virustotal"));
          const flags = `${n ? `${n} ${n === 1 ? "engine flags" : "engines flag"} it` : "Engines on VirusTotal flag it"} as malicious or suspicious.`;
          const ok = await confirm(isVersion ? {
            title: "VirusTotal flags this file",
            message: `${flags} Devices get the current version within minutes. Make it current anyway?`,
            confirmLabel: "Make it current anyway", danger: true,
          } : {
            title: "VirusTotal flags this file",
            message: `${flags} Devices of the clients you chose get it within minutes. Add it anyway?`,
            confirmLabel: "Add it anyway", danger: true,
          });
          if (ok) {
            confirmFlagged = true;
            continue;
          }
          setPhase("form");
          if (isVersion) {
            setMakeCurrent(false);
            setError(new Error("Not added: VirusTotal flags this file. Untick Make it current to add it without sending it to devices."));
          } else {
            setError(new Error("Not added: VirusTotal flags this file."));
          }
          return;
        }
        setPhase("form");
        setError(new Error(errorMessage(e)));
        // A file with a different SHA-256 than the vendor's is gone from the server; a refused setting (an archive
        // devices cannot unpack, a name in use) keeps the upload, so fixing it and trying again sends nothing twice.
        if (!(e instanceof ApiError) || e.status >= 500) return;
        const st = await uploadStatus(session.current!.id).catch(() => null);
        if (!st) session.current = null;
        return;
      }
    }
  };

  /** Stops sending and discards what the server has so far. */
  const stop = () => {
    abort.current?.abort();
    dropSession();
    setPhase("form");
    setError(null);
  };

  const requestClose = async () => {
    if (phase === "saving") return;
    if (phase === "sending" || phase === "failed") {
      if (!(await confirm({ title: "Stop the upload?", message: "What was sent so far is discarded.", confirmLabel: "Stop upload", danger: true }))) return;
      stop();
    } else {
      dropSession();
    }
    onClose();
  };

  const onDrop = (e: DragEvent) => {
    e.preventDefault();
    setDragging(false);
    pick(e.dataTransfer.files?.[0]);
  };

  const size = picked?.size ?? 0;
  const pct = size ? Math.min(100, Math.round((received / size) * 100)) : phase === "saving" ? 100 : 0;
  const wrongKind = isVersion && target!.unpack !== "none" && picked && !zip;

  return (
    <Modal
      open={open}
      onClose={() => void requestClose()}
      size="lg"
      title={isVersion ? `Upload a new version of ${target!.name}` : "Upload a file"}
      description={isVersion ? undefined : "Devices of the clients you choose keep it in the IT folder, where only SYSTEM and Administrators can change it."}
      footer={
        phase === "sending" ? (
          <Button icon={X} onClick={stop}>Cancel upload</Button>
        ) : phase === "failed" ? (
          <>
            <Button icon={X} onClick={stop}>Cancel upload</Button>
            <Button variant="primary" icon={RotateCw} onClick={() => void run()}>Retry</Button>
          </>
        ) : (
          <>
            <Button onClick={() => void requestClose()} disabled={phase === "saving"}>Cancel</Button>
            <Button variant="primary" icon={Upload} loading={phase === "saving"} onClick={() => void run()}>
              {session.current && session.current.received >= size && size > 0 ? (isVersion ? "Add version" : "Add to library") : "Upload"}
            </Button>
          </>
        )
      }
    >
      <div className="space-y-4">
        <div
          onDragOver={(e) => { e.preventDefault(); if (!busy) setDragging(true); }}
          onDragLeave={() => setDragging(false)}
          onDrop={onDrop}
          className={cx("rounded-lg border border-dashed px-4 py-3", dragging ? "border-brand-400 bg-brand-50/60" : "border-ink-300 bg-ink-50/50")}
        >
          <input ref={inputRef} type="file" className="sr-only" tabIndex={-1} aria-hidden onChange={(e) => { pick(e.target.files?.[0]); e.target.value = ""; }} />
          {picked ? (
            <div className="flex items-center gap-3">
              <FileUp className="size-5 shrink-0 text-ink-400" aria-hidden />
              <div className="min-w-0 flex-1">
                <div className="truncate text-sm font-medium text-ink-900">{picked.name}</div>
                <div className="text-[12.5px] text-ink-500">{fmtBytes(picked.size)}{zip ? " · zip archive" : ""}</div>
              </div>
              {!busy && <Button size="sm" onClick={() => inputRef.current?.click()}>Choose another</Button>}
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-3">
              <Button icon={FileUp} onClick={() => inputRef.current?.click()}>Choose a file</Button>
              <span className="text-[13px] text-ink-500">or drop it here. Up to 4 GiB.</span>
            </div>
          )}
          {phase !== "form" && (
            <div className="mt-3" aria-live="polite">
              <div className="mb-1 flex flex-wrap justify-between gap-2 text-[12.5px] text-ink-600">
                <span>{phase === "saving" ? "Checking the file on the server…" : phase === "failed" ? "The upload stopped. Retry carries on where it stopped." : "Uploading…"}</span>
                <span className="tabular-nums">{fmtBytes(received)} of {fmtBytes(size)} · {pct}%</span>
              </div>
              <div className="h-2 overflow-hidden rounded-full bg-ink-100" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={pct} aria-label="Upload progress">
                <div
                  className={cx("h-full rounded-full transition-[width]", phase === "failed" ? "bg-amber-500" : phase === "saving" ? "animate-pulse bg-emerald-500" : "bg-brand-500")}
                  style={{ width: `${pct}%` }}
                />
              </div>
            </div>
          )}
        </div>
        {wrongKind && (
          <p className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
            Devices unpack this file, so a new version must be a zip file too.
          </p>
        )}

        <fieldset disabled={busy} className="space-y-4">
          {isVersion ? (
            <>
              <Field label="Note" hint="What changed, for the version list.">
                <Input value={note} maxLength={500} placeholder="Vendor release 4.2.1" onChange={(e) => setNote(e.target.value)} />
              </Field>
              <div className="space-y-1">
                <Checkbox checked={makeCurrent} onChange={setMakeCurrent} label="Make it current" />
                <p className="pl-6 text-[12.5px] text-ink-500">
                  {makeCurrent ? "Devices replace their copy within minutes, and scripts use it from now on." : "Devices keep the current version. Make this one current later from the version list."}
                </p>
              </div>
            </>
          ) : (
            <FileFields form={form} set={set} zip={zip} problems={showErrors ? problems : {}} onUnpack={(u) => {
              if (picked && !touched.file_name) setForm((f) => ({ ...f, unpack: u, file_name: defaultFileName(picked.name, u) }));
            }} />
          )}
          <Field label="SHA-256 from the vendor" error={showErrors ? shaProblem : undefined}
            hint="Optional. When the file's SHA-256 is different, the upload is refused and nothing is kept.">
            <Input className="font-mono text-[12.5px]" value={expected} spellCheck={false} autoComplete="off" placeholder="Optional" onChange={(e) => setExpected(e.target.value)} />
          </Field>
        </fieldset>
        <div ref={errorRef}><ErrorNote error={error} /></div>
      </div>
    </Modal>
  );
}
