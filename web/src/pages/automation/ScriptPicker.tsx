// Script library types and a grouped select for choosing one script (policies, tasks, condition responses).
import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import { Select } from "@/components/ui";
import { api, type List } from "@/lib/api";

export type ScriptVariable = { name: string; label?: string; type?: string; default?: string; required?: boolean; options?: string[] };

export type ScriptRow = {
  id: number; name: string; description: string | null; category: string; language: string; os: string; default_run_as: "system" | "user";
  timeout_seconds: number; variables: ScriptVariable[] | null; builtin: boolean; updated_at: string; updated_by_name: string | null;
  archived_at: string | null; runs_30d: number; last_run_at: string | null;
};

export type ScriptDetail = ScriptRow & { content: string; created_by_name?: string | null };

export const LANGUAGES: { value: string; label: string }[] = [
  { value: "powershell", label: "PowerShell" }, { value: "cmd", label: "Batch (cmd)" }, { value: "bash", label: "Bash" }, { value: "python", label: "Python" },
];
export const languageLabel = (v: string) => LANGUAGES.find((l) => l.value === v)?.label ?? v;

/** Active scripts in the library, cached briefly for pickers. */
export function useScriptLibrary(enabled = true) {
  return useQuery({
    queryKey: ["list", "/rmm/scripts", "library"],
    queryFn: () => api.get<List<ScriptRow>>("/rmm/scripts"),
    staleTime: 30_000,
    enabled,
  });
}

export function ScriptSelect({ value, onChange, disabled, placeholder = "Choose a script…", allowNone, noneLabel = "None" }: {
  value: number | null | undefined; onChange: (id: number | null, script: ScriptRow | null) => void; disabled?: boolean; placeholder?: string;
  allowNone?: boolean; noneLabel?: string;
}) {
  const { data, isLoading } = useScriptLibrary();
  const groups = useMemo(() => {
    const m = new Map<string, ScriptRow[]>();
    for (const s of data?.items ?? []) m.set(s.category, [...(m.get(s.category) ?? []), s]);
    return [...m.entries()];
  }, [data]);
  const known = !value || (data?.items ?? []).some((s) => s.id === value);
  return (
    <Select
      aria-label="Script"
      value={value || ""}
      disabled={disabled || isLoading}
      onChange={(e) => {
        const id = e.target.value ? Number(e.target.value) : null;
        onChange(id, (data?.items ?? []).find((s) => s.id === id) ?? null);
      }}
    >
      <option value="">{isLoading ? "Loading scripts…" : allowNone ? noneLabel : placeholder}</option>
      {!known && <option value={value!}>Script #{value} (archived or deleted)</option>}
      {groups.map(([cat, items]) => (
        <optgroup key={cat} label={cat}>
          {items.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
        </optgroup>
      ))}
    </Select>
  );
}
