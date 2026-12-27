// A new folder, or a new, empty text file, in the folder that is open. An item that already has the name is never
// replaced. The file is an empty upload, so agents from before this dialog take it too; it then opens in the editor.
import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Button, ErrorNote, Input, Modal, useFeedback } from "@/components/ui";
import { ApiError } from "@/lib/api";
import { ghostCall, type Workspace } from "../api";
import { outcomeMessage } from "../ChangeDialog";
import { joinPath, nameProblem, uploadFile, type FileItem } from "./common";

export function NewItemDialog({ ws, folder, kind, onClose, onCreated }: {
  ws: Workspace; folder: string; kind: "file" | "folder"; onClose: () => void; onCreated: (it: FileItem) => void;
}) {
  const qc = useQueryClient();
  const { toast } = useFeedback();
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const name = text.trim();
  const problem = nameProblem(name);
  const ready = !!name && !problem && !busy;
  const run = async () => {
    if (!ready) return;
    setBusy(true);
    setError(null);
    const path = joinPath(folder, name);
    try {
      const res = kind === "folder"
        ? await ghostCall(ws.id, "files.create_folder", { path })
        : await uploadFile(ws, path, new Blob([]), { exists: false }, "create");
      void qc.invalidateQueries({ queryKey: ["ghost", ws.id] });
      void qc.invalidateQueries({ queryKey: ["ghost-operations", ws.id] });
      // The dialog stays open with the reason, so another name can be tried.
      if (res.status === "stale") throw new ApiError(409, `An item named ${name} already exists in this folder. Nothing was changed.`, res.status);
      if (res.status === "failed" || res.status === "refused") throw new ApiError(409, res.error ?? `The device answered ${res.status}`, res.status);
      const msg = outcomeMessage(res, `${name} created`);
      toast(msg.text, msg.tone);
      onClose();
      if (res.status === "ok") {
        onCreated({
          name, path, kind, folder: kind === "folder", size: kind === "file" ? 0 : null, modified: null, created: null,
          attributes: [], cloud_only: false, protected: null, link: null,
        });
      }
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open onClose={busy ? () => undefined : onClose} size="md" title={kind === "folder" ? "New folder" : "New text file"}
      description={<>In <span className="font-mono text-xs break-all">{folder}</span></>}
      footer={<><Button onClick={onClose} disabled={busy}>Cancel</Button><Button variant="primary" loading={busy} disabled={!ready} onClick={() => void run()}>Create</Button></>}>
      <form className="space-y-3 text-[13.5px]" onSubmit={(e) => { e.preventDefault(); void run(); }}>
        <label className="block">
          <span className="mb-1 block text-xs font-medium text-ink-600">Name</span>
          <Input value={text} onChange={(e) => { setText(e.target.value); setError(null); }} placeholder={kind === "folder" ? "" : "notes.txt"} autoFocus spellCheck={false} autoComplete="off" readOnly={busy} />
        </label>
        {problem && <p className="text-xs text-red-700">{problem}</p>}
        {kind === "file" && <p className="text-ink-700">Use any extension, such as .txt, .ps1, or .json, or none. The new file opens in the text editor.</p>}
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}
