// What a device's last heartbeat metrics say, for the pages that show them. No imports, so node can test it.

type Volume = { name: string; total: number; free: number };

/** The volume whose use the server keeps over time (systemVolume in server/internal/rmm/ingest.go): C: on Windows, / elsewhere, else the first. */
export function systemVolume<V extends Volume>(metrics: { volumes?: V[] | null } | null | undefined): V | null {
  const volumes = metrics?.volumes ?? [];
  return volumes.find((v) => v.name.toUpperCase().startsWith("C:") || v.name === "/") ?? volumes[0] ?? null;
}
