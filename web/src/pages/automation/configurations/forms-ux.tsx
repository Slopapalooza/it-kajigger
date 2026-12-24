// User experience sections: File Explorer (agent protocol 16.13) and wallpaper and lock screen (16.11).
import { Link } from "react-router";
import { Badge, Field, Select, Switch } from "@/components/ui";
import { EXPLORER, EXPLORER_GROUPS } from "@/lib/configCatalog";
import { useLibraryFiles, type LibraryFile } from "@/lib/library";
import { useScope } from "@/lib/scope";
import { Segmented } from "../shared";
import { MODE_NOTE, RowList, ValueRows, type UserValue } from "./fields";
import type { PartDef, PartFieldsProps, Problems } from "./forms";

// ---------------------------------------------------------------- File Explorer

export type ExplorerDraft = { skip_admins: boolean; values: Record<string, UserValue | undefined> };

function ExplorerFields({ draft, set, problems }: PartFieldsProps<ExplorerDraft>) {
  const change = (key: string, v: UserValue | undefined) => set((d) => ({ ...d, values: { ...d.values, [key]: v } }));
  return (
    <div className="space-y-4">
      <p className="text-[13px] text-ink-600">
        Applied for every user of the device: at once for users who are signed in, and at their next sign-in for the others.
        Most values show in new File Explorer windows; the ones marked need File Explorer to restart or the user to sign in again.
      </p>
      {EXPLORER_GROUPS.map((g) => (
        <RowList key={g} title={g}>
          <ValueRows
            values={draft.values}
            onChange={change}
            defs={EXPLORER.filter((d) => d.group === g).map((d) => ({
              key: d.key, label: d.label, help: d.help, choices: d.choices,
              badges: <>{d.win11 && <Badge>Windows 11</Badge>}{d.restart && <Badge tone="blue">After sign-in</Badge>}</>,
            }))}
          />
        </RowList>
      ))}
      <p className="text-[12.5px] text-ink-500">{MODE_NOTE}</p>
      {problems.values && <p className="text-[13px] text-red-600">{problems.values}</p>}
      <Switch checked={draft.skip_admins} onChange={(skip_admins) => set((d) => ({ ...d, skip_admins }))}
        label="Leave administrators alone" help="Users in the device's local Administrators group keep their own settings." />
    </div>
  );
}

export const explorerDef: PartDef<ExplorerDraft> = {
  blank: () => ({ skip_admins: false, values: { file_extensions: { value: "true", mode: "enforce" } } }),
  draftOf: (s) => {
    const values: ExplorerDraft["values"] = {};
    for (const [k, v] of Object.entries(s.values ?? {}) as [string, { value: unknown; mode?: string }][]) {
      values[k] = { value: String(v.value), mode: v.mode === "enforce" ? "enforce" : "once" };
    }
    return { skip_admins: !!s.skip_admins, values };
  },
  settingsOf: (d) => {
    const values: Record<string, { value: string | boolean; mode: string }> = {};
    for (const [k, v] of Object.entries(d.values)) {
      if (!v) continue;
      values[k] = { value: v.value === "true" ? true : v.value === "false" ? false : v.value, mode: v.mode };
    }
    return { skip_admins: d.skip_admins, values };
  },
  labelOf: () => "File Explorer",
  problemsOf: (d): Problems => (Object.values(d.values).some(Boolean) ? {} : { values: "Set at least one value." }),
  conflictKeys: (d) => Object.entries(d.values).filter(([, v]) => !!v).map(([k]) => `explorer:${k}`),
  Fields: ExplorerFields,
};

// ---------------------------------------------------------------- wallpaper and lock screen

export type WallpaperStyle = "fill" | "fit" | "stretch" | "tile" | "center" | "span";
export type WallpaperDraft = {
  desktop: boolean; deskFile: string; style: WallpaperStyle; mode: "once" | "enforce"; lock: boolean; lockFile: string; skip_admins: boolean;
};
const STYLES: { value: WallpaperStyle; label: string }[] = [
  { value: "fill", label: "Fill" }, { value: "fit", label: "Fit" }, { value: "stretch", label: "Stretch" },
  { value: "tile", label: "Tile" }, { value: "center", label: "Center" }, { value: "span", label: "Span" },
];
const MAX_IMAGE = 50 * 1024 * 1024;
const isImage = (f: LibraryFile) => /\.(jpe?g|png|bmp)$/i.test(f.file_name) && (f.current_version?.size ?? 0) <= MAX_IMAGE;
/** The library file reaches every device the bundle may apply to. */
const reaches = (f: LibraryFile, b: { all_clients: boolean; client_ids: number[] }) =>
  f.all_clients || (!b.all_clients && b.client_ids.length > 0 && b.client_ids.every((id) => f.clients.some((c) => c.id === id)));

function ImagePicker({ value, onChange, bundle, label, error }: {
  value: string; onChange: (v: string) => void; bundle: { all_clients: boolean; client_ids: number[] }; label: string; error?: string;
}) {
  const scope = useScope();
  const { data, isLoading } = useLibraryFiles();
  const all = data?.items ?? [];
  const usable = all.filter((f) => isImage(f) && reaches(f, bundle));
  const current = all.find((f) => String(f.id) === value);
  return (
    <Field label={label} required error={error ?? (current && !usable.includes(current) ? "This image is not available to every client of this configuration, or is no longer an image of at most 50 MB." : undefined)}
      hint={!isLoading && usable.length === 0
        ? <>No image in the file library reaches every client of this configuration. <Link to={scope.to("/file-library")} className="font-medium text-brand-700 hover:underline">Upload</Link> a .jpg, .png, or .bmp of at most 50 MB, available to those clients.</>
        : "A .jpg, .png, or .bmp from the file library, at most 50 MB, available to every client of this configuration. A new version of the file reaches devices by itself."}>
      <Select value={value} onChange={(e) => onChange(e.target.value)} disabled={isLoading}>
        <option value="">{isLoading ? "Loading the library…" : "Choose an image…"}</option>
        {value && !current && <option value={value}>File #{value} (deleted, or not available to you)</option>}
        {current && !usable.includes(current) && <option value={value}>{current.name} · {current.file_name}</option>}
        {usable.map((f) => <option key={f.id} value={String(f.id)}>{f.name} · {f.file_name}</option>)}
      </Select>
    </Field>
  );
}

function WallpaperFields({ draft: d, set, problems, bundle }: PartFieldsProps<WallpaperDraft>) {
  const patch = (p: Partial<WallpaperDraft>) => set((x) => ({ ...x, ...p }));
  return (
    <div className="space-y-5">
      <section className="space-y-3">
        <Switch checked={d.desktop} onChange={(desktop) => patch({ desktop })} label="Desktop background" help="For each user of the device. Signed-in users see it at once." />
        {d.desktop && (
          <div className="space-y-3 border-l-2 border-ink-100 pl-4">
            <ImagePicker label="Image" value={d.deskFile} onChange={(deskFile) => patch({ deskFile })} bundle={bundle} error={problems.deskFile} />
            <Field label="Fit">
              <Select className="w-40" value={d.style} onChange={(e) => patch({ style: e.target.value as WallpaperStyle })}>
                {STYLES.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
              </Select>
            </Field>
            <Field label="How often" hint={MODE_NOTE}>
              <Segmented<"once" | "enforce"> label="How often" value={d.mode} onChange={(mode) => patch({ mode })}
                options={[{ value: "once", label: "Set once" }, { value: "enforce", label: "Enforce" }]} />
            </Field>
            <Switch checked={d.skip_admins} onChange={(skip_admins) => patch({ skip_admins })} label="Leave administrators alone" help="Users in the device's local Administrators group keep their own background." />
          </div>
        )}
      </section>
      <section className="space-y-3">
        <Switch checked={d.lock} onChange={(lock) => patch({ lock })} label="Lock screen image" help="For the whole device. Users cannot change it while it is set." />
        {d.lock && (
          <div className="space-y-3 border-l-2 border-ink-100 pl-4">
            <ImagePicker label="Image" value={d.lockFile} onChange={(lockFile) => patch({ lockFile })} bundle={bundle} error={problems.lockFile} />
            <p className="text-[12.5px] text-ink-500">Windows Home may ignore it, and Server Core has no lock screen; those devices show it as not applicable.</p>
          </div>
        )}
      </section>
      {problems.empty && <p className="text-[13px] text-red-600">{problems.empty}</p>}
    </div>
  );
}

/** The library file a stored image names: `{ file: { file_id } }` (docs/api/rmm.md). */
const fileIdOf = (x: any): string => String(x?.file?.file_id ?? x?.file_id ?? "") || "";

export const wallpaperDef: PartDef<WallpaperDraft> = {
  blank: () => ({ desktop: true, deskFile: "", style: "fill", mode: "once", lock: false, lockFile: "", skip_admins: false }),
  draftOf: (s) => ({
    desktop: !!s.desktop, deskFile: fileIdOf(s.desktop), style: s.desktop?.style ?? "fill", mode: s.desktop?.mode === "enforce" ? "enforce" : "once",
    lock: !!s.lock_screen, lockFile: fileIdOf(s.lock_screen), skip_admins: !!s.skip_admins,
  }),
  settingsOf: (d) => ({
    ...(d.desktop ? { desktop: { file: { file_id: Number(d.deskFile) }, style: d.style, mode: d.mode } } : {}),
    ...(d.lock ? { lock_screen: { file: { file_id: Number(d.lockFile) } } } : {}),
    ...(d.desktop ? { skip_admins: d.skip_admins } : {}),
  }),
  labelOf: () => "Wallpaper and lock screen",
  problemsOf: (d) => {
    const out: Problems = {};
    if (!d.desktop && !d.lock) out.empty = "Set the desktop background, the lock screen image, or both.";
    if (d.desktop && !d.deskFile) out.deskFile = "Choose an image.";
    if (d.lock && !d.lockFile) out.lockFile = "Choose an image.";
    return out;
  },
  conflictKeys: (d) => [...(d.desktop ? ["wallpaper:desktop"] : []), ...(d.lock ? ["wallpaper:lock_screen"] : [])],
  Fields: WallpaperFields,
};
