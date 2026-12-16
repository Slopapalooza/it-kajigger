// The Files panel's text editor: opens a text file from the device (audited as opened), highlights it by its type,
// and saves it back through a staged upload that expects the content it replaces (its SHA-256), so a file that
// changed on the device meanwhile is never overwritten. Encoding and line ends are written back as they were.
import CodeMirror, { EditorView, keymap, type Extension } from "@uiw/react-codemirror";
import { useQueryClient } from "@tanstack/react-query";
import { Copy, Download, RefreshCcw, Save, TriangleAlert } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { Badge, Button, Checkbox, ErrorNote, Loading, Modal, Select, useFeedback } from "@/components/ui";
import { ApiError, errorMessage } from "@/lib/api";
import { copyText } from "@/lib/clipboard";
import { fmtBytes } from "@/lib/format";
import type { Workspace } from "../api";
import { fetchFile, sha256Hex, uploadFile, type FileItem } from "./common";
import { decode, encode, encodingNames, languageOf, languages, loadLanguage, type Encoding, type Eol } from "./text";

/** Larger files are not opened here; download them instead. */
export const MAX_TEXT_BYTES = 5 * 1024 * 1024;

type Opened = { bytes: number; sha256: string; text: string; encoding: Encoding; eol: Eol; mixed: boolean };

export function TextEditor({ ws, item, canEdit, onClose, onDownload }: {
  ws: Workspace; item: FileItem; canEdit: boolean; onClose: () => void; onDownload: (it: FileItem) => void;
}) {
  const qc = useQueryClient();
  const { toast, confirm } = useFeedback();
  const [opened, setOpened] = useState<Opened | null>(null);
  const [binary, setBinary] = useState(false);
  const [loadError, setLoadError] = useState<unknown>(null);
  const [text, setText] = useState("");
  const [encoding, setEncoding] = useState<Encoding>("utf-8");
  const [eol, setEol] = useState<Eol>("crlf");
  const [lang, setLang] = useState(() => languageOf(item.name));
  const [langExt, setLangExt] = useState<Extension | null>(null);
  const [wrap, setWrap] = useState(false);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<unknown>(null);
  const [stale, setStale] = useState(false);
  const tooBig = (item.size ?? 0) > MAX_TEXT_BYTES;
  const readOnlyFile = item.attributes.includes("read_only");
  const editable = canEdit && !readOnlyFile && !stale;

  const load = async () => {
    setLoadError(null);
    setOpened(null);
    setStale(false);
    setSaveError(null);
    try {
      const file = await fetchFile(ws, item.path, () => undefined, "view");
      const bytes = new Uint8Array(file.size);
      let at = 0;
      for (const p of file.parts) { bytes.set(p, at); at += p.byteLength; }
      const d = decode(bytes);
      if ("binary" in d) { setBinary(true); return; }
      setOpened({ bytes: bytes.length, sha256: await sha256Hex(bytes), text: d.text, encoding: d.encoding, eol: d.eol, mixed: d.mixed });
      setText(d.text.replace(/\r\n?/g, "\n"));
      setEncoding(d.encoding);
      setEol(d.eol);
    } catch (e) {
      setLoadError(e);
    }
  };
  // Opened once (development mode runs effects twice; each open is audited).
  const opening = useRef(false);
  useEffect(() => {
    if (opening.current || tooBig) return;
    opening.current = true;
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  useEffect(() => {
    let live = true;
    void loadLanguage(lang).then((l) => live && setLangExt(l));
    return () => { live = false; };
  }, [lang]);

  const original = opened?.text.replace(/\r\n?/g, "\n") ?? "";
  const dirty = !!opened && (text !== original || encoding !== opened.encoding || eol !== opened.eol);

  const save = async () => {
    if (!opened || !dirty || saving || !editable) return;
    setSaving(true);
    setSaveError(null);
    try {
      let bytes: Uint8Array;
      try {
        bytes = encode(text, encoding, eol);
      } catch (e) {
        throw new ApiError(400, errorMessage(e));
      }
      const res = await uploadFile(ws, item.path, new Blob([bytes as BlobPart]), { kind: "file", size: opened.bytes, sha256: opened.sha256 }, "edit");
      if (res.status === "ok") {
        const sum = await sha256Hex(bytes);
        setOpened({ bytes: bytes.length, sha256: sum, text, encoding, eol, mixed: false });
        toast(`${item.name} saved`, "success");
        void qc.invalidateQueries({ queryKey: ["ghost", ws.id] });
        void qc.invalidateQueries({ queryKey: ["ghost-operations", ws.id] });
      } else if (res.status === "stale") {
        setStale(true);
      } else {
        throw new ApiError(409, res.error ?? `The device answered ${res.status}`, res.status);
      }
    } catch (e) {
      setSaveError(e);
    } finally {
      setSaving(false);
    }
  };
  const saveRef = useRef(save);
  saveRef.current = save;

  const extensions = useMemo(() => [
    ...(langExt ? [langExt] : []),
    ...(wrap ? [EditorView.lineWrapping] : []),
    keymap.of([{ key: "Mod-s", preventDefault: true, run: () => { void saveRef.current(); return true; } }]),
  ], [langExt, wrap]);

  const close = async () => {
    if (saving) return;
    if (dirty && !(await confirm({ title: "Discard your changes?", message: `${item.name} has changes that were not saved to the device.`, confirmLabel: "Discard", danger: true }))) return;
    onClose();
  };
  const reload = async () => {
    if (dirty && !stale && !(await confirm({ title: "Reload from the device?", message: "Your changes are discarded.", confirmLabel: "Reload", danger: true }))) return;
    await load();
  };

  const status = !opened ? null : (
    <div className="flex flex-wrap items-center gap-2 text-xs text-ink-600">
      <Select value={lang} onChange={(e) => setLang(e.target.value)} className="h-7 w-auto text-xs" aria-label="Highlighting">
        {Object.entries(languages).map(([k, l]) => <option key={k} value={k}>{l.label}</option>)}
      </Select>
      <Select value={encoding} onChange={(e) => setEncoding(e.target.value as Encoding)} disabled={!editable} className="h-7 w-auto text-xs" aria-label="Encoding">
        {Object.entries(encodingNames).map(([k, n]) => <option key={k} value={k}>{n}</option>)}
      </Select>
      <Select value={eol} onChange={(e) => setEol(e.target.value as Eol)} disabled={!editable} className="h-7 w-auto text-xs" aria-label="Line ends">
        <option value="crlf">Windows line ends (CRLF)</option>
        <option value="lf">Unix line ends (LF)</option>
      </Select>
      <Checkbox checked={wrap} onChange={setWrap} label={<span className="text-xs">Wrap lines</span>} />
      <span className="ml-auto tabular-nums">{text.split("\n").length.toLocaleString()} lines · {fmtBytes(opened.bytes)} on the device</span>
    </div>
  );

  return (
    <Modal open onClose={() => void close()} size="xl" title={item.name}
      description={<span className="font-mono text-xs break-all">{item.path}</span>}
      footer={opened ? (
        <>
          {dirty && !stale && <span className="mr-auto text-xs text-amber-800">Not saved yet</span>}
          <Button icon={RefreshCcw} onClick={() => void reload()} disabled={saving}>Reload</Button>
          <Button onClick={() => void close()} disabled={saving}>Close</Button>
          {canEdit && <Button variant="primary" icon={Save} loading={saving} disabled={!dirty || !editable} onClick={() => void save()}>Save</Button>}
        </>
      ) : <Button onClick={onClose}>Close</Button>}>
      {tooBig || binary ? (
        <div className="space-y-3 text-[13.5px]">
          <p className="text-ink-700">{tooBig
            ? `This file is ${fmtBytes(item.size)}; the editor opens files up to ${fmtBytes(MAX_TEXT_BYTES)}.`
            : "This is not a text file (it holds bytes that text does not), so it is not opened in the editor."}</p>
          <Button icon={Download} onClick={() => { onDownload(item); onClose(); }}>Download it instead</Button>
        </div>
      ) : loadError ? <ErrorNote error={loadError} /> : !opened ? <Loading label="Reading the file from the device" /> : (
        <div className="space-y-2.5">
          {status}
          {(readOnlyFile || !canEdit) && <Badge>{readOnlyFile ? "The file is marked read-only on the device; it opens for reading" : "Read only in this workspace"}</Badge>}
          {opened.mixed && <p className="text-xs text-amber-800">The file mixes Windows and Unix line ends. Saving writes them all as {eol === "crlf" ? "CRLF" : "LF"}.</p>}
          {stale && (
            <div className="flex gap-2.5 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2.5 text-[13px] text-amber-950">
              <TriangleAlert className="mt-0.5 size-4 shrink-0" />
              <div className="min-w-0 flex-1">
                <b className="font-semibold">The file changed on the device after you opened it.</b> Nothing was saved, so that change is not overwritten.
                Copy your text if you need it, then reload the file and make your edit again.
                <div className="mt-2 flex gap-2">
                  <Button size="sm" icon={Copy} onClick={() => void copyText(text).then((ok) => toast(ok ? "Your text is copied" : "The browser did not copy it", ok ? "success" : "error"))}>Copy your text</Button>
                  <Button size="sm" icon={RefreshCcw} onClick={() => void load()}>Reload from the device</Button>
                </div>
              </div>
            </div>
          )}
          <div className="overflow-hidden rounded-lg border border-ink-200 text-[13px]">
            <CodeMirror
              value={text}
              height="58vh"
              theme="dark"
              extensions={extensions}
              editable={editable}
              readOnly={!editable}
              basicSetup={{ lineNumbers: true, foldGutter: true, highlightActiveLine: editable, tabSize: 4 }}
              onChange={setText}
            />
          </div>
          <ErrorNote error={saveError} />
          <p className="text-xs text-ink-500">Saving sends the whole file to a staging folder on the device. It replaces the file only if the file there is still the one opened here (same SHA-256). It is recorded and audited with both hashes. Ctrl+S saves.</p>
        </div>
      )}
    </Modal>
  );
}
