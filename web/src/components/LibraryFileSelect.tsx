// Picks one file from the file library, for script variables of type "Library file". The value is the file's ID as
// text ("12"), as scripts, tasks, and policies store it.
import { useMemo } from "react";
import { scopeLabel, useLibraryFiles } from "@/lib/library";
import { Select } from "./ui";

export function LibraryFileSelect({ value, onChange, required, disabled, emptyLabel = "Choose a file…", ariaLabel = "Library file" }: {
  value: string; onChange: (id: string) => void; required?: boolean; disabled?: boolean; emptyLabel?: string; ariaLabel?: string;
}) {
  const { data, isLoading, error } = useLibraryFiles();
  const files = useMemo(() => data?.items ?? [], [data]);
  const known = !value || files.some((f) => String(f.id) === value);
  return (
    <Select aria-label={ariaLabel} value={value} required={required} disabled={disabled || isLoading} onChange={(e) => onChange(e.target.value)}>
      <option value="">{isLoading ? "Loading the library…" : error ? "Could not load the library" : emptyLabel}</option>
      {!known && <option value={value}>File #{value} (deleted, or not available to you)</option>}
      {files.map((f) => (
        <option key={f.id} value={String(f.id)}>
          {f.name} · {f.file_name}{f.all_clients ? "" : ` · ${scopeLabel(f, 2)} only`}
        </option>
      ))}
    </Select>
  );
}
