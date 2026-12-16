// The Files panel's clipboard: items copied or cut in one workspace, until they are pasted (cut) or replaced. It is
// kept per workspace for as long as the page is open, so switching panels or folders keeps it.
import { useSyncExternalStore } from "react";
import type { FileItem } from "./common";

export type Clip = { mode: "copy" | "cut"; from: string; items: FileItem[] };

const clips = new Map<number, Clip>();
const listeners = new Set<() => void>();

export function setClip(workspaceId: number, clip: Clip | null) {
  if (clip && clip.items.length) clips.set(workspaceId, clip);
  else clips.delete(workspaceId);
  listeners.forEach((l) => l());
}

export function useClip(workspaceId: number): Clip | null {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => clips.get(workspaceId) ?? null,
  );
}
