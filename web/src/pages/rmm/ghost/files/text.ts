// Text files for the Files panel's editor: which encoding and line ends a file uses (so a save writes them back the
// same way), whether it is text at all, and which highlighting fits its name.
import { StreamLanguage, type StreamParser } from "@codemirror/language";

export type Encoding = "utf-8" | "utf-8-bom" | "utf-16le" | "utf-16be" | "windows-1252";
export type Eol = "crlf" | "lf";

export const encodingNames: Record<Encoding, string> = {
  "utf-8": "UTF-8", "utf-8-bom": "UTF-8 with BOM", "utf-16le": "UTF-16 LE", "utf-16be": "UTF-16 BE", "windows-1252": "Windows-1252 (ANSI)",
};

/** Bytes as text: the encoding from a byte order mark, else UTF-8 if the bytes are valid UTF-8, else Windows-1252. */
export function decode(bytes: Uint8Array): { text: string; encoding: Encoding; eol: Eol; mixed: boolean } | { binary: true } {
  let encoding: Encoding;
  let body = bytes;
  if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    encoding = "utf-8-bom";
    body = bytes.subarray(3);
  } else if (bytes[0] === 0xff && bytes[1] === 0xfe) {
    encoding = "utf-16le";
    body = bytes.subarray(2);
  } else if (bytes[0] === 0xfe && bytes[1] === 0xff) {
    encoding = "utf-16be";
    body = bytes.subarray(2);
  } else {
    // A NUL byte near the start, without a UTF-16 mark: a binary file.
    if (bytes.subarray(0, 8192).includes(0)) return { binary: true };
    encoding = "utf-8";
  }
  let text: string;
  if (encoding === "utf-8") {
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(body);
    } catch {
      encoding = "windows-1252";
      text = new TextDecoder("windows-1252").decode(body);
    }
  } else {
    text = new TextDecoder(encoding === "utf-8-bom" ? "utf-8" : encoding).decode(body);
  }
  const crlf = (text.match(/\r\n/g) ?? []).length;
  const lf = (text.match(/\n/g) ?? []).length - crlf;
  return { text, encoding, eol: crlf >= lf && crlf > 0 ? "crlf" : lf > 0 ? "lf" : "crlf", mixed: crlf > 0 && lf > 0 };
}

// Windows-1252's characters 0x80-0x9F; the rest of 0xA0-0xFF is Latin-1.
const cp1252: Record<number, number> = {
  0x20ac: 0x80, 0x201a: 0x82, 0x0192: 0x83, 0x201e: 0x84, 0x2026: 0x85, 0x2020: 0x86, 0x2021: 0x87, 0x02c6: 0x88, 0x2030: 0x89, 0x0160: 0x8a,
  0x2039: 0x8b, 0x0152: 0x8c, 0x017d: 0x8e, 0x2018: 0x91, 0x2019: 0x92, 0x201c: 0x93, 0x201d: 0x94, 0x2022: 0x95, 0x2013: 0x96, 0x2014: 0x97,
  0x02dc: 0x98, 0x2122: 0x99, 0x0161: 0x9a, 0x203a: 0x9b, 0x0153: 0x9c, 0x017e: 0x9e, 0x0178: 0x9f,
};

/** Text as bytes in an encoding, with its line ends. Throws when a character does not exist in Windows-1252. */
export function encode(text: string, encoding: Encoding, eol: Eol): Uint8Array {
  const body = text.replace(/\r\n?/g, "\n").replace(/\n/g, eol === "crlf" ? "\r\n" : "\n");
  if (encoding === "utf-8" || encoding === "utf-8-bom") {
    const utf8 = new TextEncoder().encode(body);
    if (encoding === "utf-8") return utf8;
    const out = new Uint8Array(utf8.length + 3);
    out.set([0xef, 0xbb, 0xbf]);
    out.set(utf8, 3);
    return out;
  }
  if (encoding === "utf-16le" || encoding === "utf-16be") {
    const out = new Uint8Array(2 + body.length * 2);
    const le = encoding === "utf-16le";
    out.set(le ? [0xff, 0xfe] : [0xfe, 0xff]);
    for (let i = 0; i < body.length; i++) {
      const u = body.charCodeAt(i);
      out[2 + i * 2] = le ? u & 0xff : u >> 8;
      out[3 + i * 2] = le ? u >> 8 : u & 0xff;
    }
    return out;
  }
  const out = new Uint8Array(body.length);
  let n = 0;
  for (const ch of body) {
    const u = ch.codePointAt(0)!;
    const b = u < 0x80 || (u >= 0xa0 && u <= 0xff) ? u : cp1252[u];
    if (b === undefined) throw new Error(`"${ch}" does not exist in Windows-1252. Save the file as UTF-8 instead.`);
    out[n++] = b;
  }
  return out.subarray(0, n);
}

// ---------------------------------------------------------------- highlighting

/** Batch files (.bat, .cmd): comments, labels, variables, strings, and the commands they use most. */
const batchParser: StreamParser<{ start: boolean }> = {
  startState: () => ({ start: true }),
  token(stream, state) {
    if (stream.sol()) state.start = true;
    if (stream.eatSpace()) return null;
    if (state.start && (stream.match(/^rem(\s|$)/i) || stream.match("::"))) {
      stream.skipToEnd();
      return "comment";
    }
    if (state.start && stream.match(/^:[^\s]+/)) {
      state.start = false;
      return "labelName";
    }
    if (stream.match(/^@/)) return "meta";
    state.start = false;
    if (stream.match(/^%%~?[a-z]/i) || stream.match(/^%[^%\s]+%/) || stream.match(/^![^!\s]+!/) || stream.match(/^%~?[0-9*]/)) return "variableName";
    if (stream.match(/^"[^"]*"?/)) return "string";
    if (stream.match(/^(if|else|for|in|do|goto|call|set|setlocal|endlocal|echo|exit|not|exist|defined|errorlevel|equ|neq|lss|leq|gtr|geq|shift|pushd|popd|start|title|pause|cls|copy|del|move|mkdir|md|rmdir|rd|cd|type|choice)\b/i)) return "keyword";
    if (stream.match(/^(>>|>|<|\||&&|&|\(|\))/)) return "operator";
    stream.next();
    return null;
  },
};

type Lang = { label: string; load: () => Promise<StreamParser<unknown>> };
const mode = <T,>(p: Promise<T>, pick: (m: T) => unknown) => p.then((m) => pick(m) as StreamParser<unknown>);

export const languages: Record<string, Lang> = {
  plain: { label: "Plain text", load: async () => ({ token: (s) => { s.skipToEnd(); return null; } }) },
  powershell: { label: "PowerShell", load: () => mode(import("@codemirror/legacy-modes/mode/powershell"), (m) => m.powerShell) },
  batch: { label: "Batch", load: async () => batchParser as StreamParser<unknown> },
  xml: { label: "XML", load: () => mode(import("@codemirror/legacy-modes/mode/xml"), (m) => m.xml) },
  html: { label: "HTML", load: () => mode(import("@codemirror/legacy-modes/mode/xml"), (m) => m.html) },
  json: { label: "JSON", load: () => mode(import("@codemirror/legacy-modes/mode/javascript"), (m) => m.json) },
  javascript: { label: "JavaScript", load: () => mode(import("@codemirror/legacy-modes/mode/javascript"), (m) => m.javascript) },
  typescript: { label: "TypeScript", load: () => mode(import("@codemirror/legacy-modes/mode/javascript"), (m) => m.typescript) },
  yaml: { label: "YAML", load: () => mode(import("@codemirror/legacy-modes/mode/yaml"), (m) => m.yaml) },
  ini: { label: "INI / registry file", load: () => mode(import("@codemirror/legacy-modes/mode/properties"), (m) => m.properties) },
  toml: { label: "TOML", load: () => mode(import("@codemirror/legacy-modes/mode/toml"), (m) => m.toml) },
  sql: { label: "SQL", load: () => mode(import("@codemirror/legacy-modes/mode/sql"), (m) => m.msSQL) },
  css: { label: "CSS", load: () => mode(import("@codemirror/legacy-modes/mode/css"), (m) => m.css) },
  vbscript: { label: "VBScript", load: () => mode(import("@codemirror/legacy-modes/mode/vbscript"), (m) => m.vbScript) },
  csharp: { label: "C#", load: () => mode(import("@codemirror/legacy-modes/mode/clike"), (m) => m.csharp) },
  python: { label: "Python", load: () => mode(import("@codemirror/legacy-modes/mode/python"), (m) => m.python) },
  shell: { label: "Shell", load: () => mode(import("@codemirror/legacy-modes/mode/shell"), (m) => m.shell) },
  nginx: { label: "nginx", load: () => mode(import("@codemirror/legacy-modes/mode/nginx"), (m) => m.nginx) },
  dockerfile: { label: "Dockerfile", load: () => mode(import("@codemirror/legacy-modes/mode/dockerfile"), (m) => m.dockerFile) },
  diff: { label: "Diff", load: () => mode(import("@codemirror/legacy-modes/mode/diff"), (m) => m.diff) },
};

const byExtension: Record<string, string> = {
  ps1: "powershell", psm1: "powershell", psd1: "powershell", pssc: "powershell",
  bat: "batch", cmd: "batch",
  xml: "xml", config: "xml", xaml: "xml", csproj: "xml", vbproj: "xml", props: "xml", targets: "xml", manifest: "xml", ps1xml: "xml", admx: "xml",
  adml: "xml", xsd: "xml", xsl: "xml", xslt: "xml", svg: "xml", resx: "xml", nuspec: "xml", wsb: "xml", wxs: "xml", plist: "xml", rdl: "xml",
  html: "html", htm: "html", hta: "html",
  json: "json", jsonc: "json", webmanifest: "json",
  js: "javascript", mjs: "javascript", cjs: "javascript", ts: "typescript",
  yml: "yaml", yaml: "yaml",
  ini: "ini", inf: "ini", cfg: "ini", conf: "ini", properties: "ini", reg: "ini", url: "ini", rdp: "ini", desktop: "ini",
  toml: "toml", sql: "sql", css: "css", vbs: "vbscript", vb: "vbscript", cs: "csharp", py: "python", sh: "shell", bash: "shell",
  diff: "diff", patch: "diff",
};

/** The highlighting for a file name (plain text when none fits). */
export function languageOf(name: string): string {
  const lower = name.toLowerCase();
  if (lower === "dockerfile") return "dockerfile";
  if (lower === "nginx.conf") return "nginx";
  const ext = lower.includes(".") ? lower.split(".").pop()! : "";
  return byExtension[ext] ?? "plain";
}

/** File types opened in the editor with a click (others open their properties). */
const textExtensions = new Set([...Object.keys(byExtension), "txt", "log", "md", "csv", "tsv", "nfo", "env", "gitignore", "lst", "sub", "srt", "markdown"]);
export function isTextName(name: string) {
  const lower = name.toLowerCase();
  const ext = lower.includes(".") ? lower.split(".").pop()! : "";
  return textExtensions.has(ext) || lower === "hosts" || lower === "lmhosts" || lower === "dockerfile";
}

export async function loadLanguage(key: string) {
  const parser = await (languages[key] ?? languages.plain!).load();
  return StreamLanguage.define(parser);
}
