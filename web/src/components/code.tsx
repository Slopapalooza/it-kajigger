// Script editor (CodeMirror) with PowerShell, shell, and Python highlighting.
import { StreamLanguage } from "@codemirror/language";
import { powerShell } from "@codemirror/legacy-modes/mode/powershell";
import { python } from "@codemirror/legacy-modes/mode/python";
import { shell } from "@codemirror/legacy-modes/mode/shell";
import CodeMirror from "@uiw/react-codemirror";
import { useMemo } from "react";

const languages: Record<string, () => ReturnType<typeof StreamLanguage.define>> = {
  powershell: () => StreamLanguage.define(powerShell),
  bash: () => StreamLanguage.define(shell),
  python: () => StreamLanguage.define(python),
};

export function CodeEditor({ value, onChange, language = "powershell", height = "420px", readOnly }: {
  value: string; onChange?: (v: string) => void; language?: string; height?: string; readOnly?: boolean;
}) {
  const extensions = useMemo(() => (languages[language] ? [languages[language]!()] : []), [language]);
  return (
    <div className="overflow-hidden rounded-lg border border-ink-200 text-[13px]">
      <CodeMirror
        value={value}
        height={height}
        theme="dark"
        extensions={extensions}
        readOnly={readOnly}
        editable={!readOnly}
        basicSetup={{ lineNumbers: true, foldGutter: false, highlightActiveLine: !readOnly, tabSize: 4 }}
        onChange={onChange}
      />
    </div>
  );
}
