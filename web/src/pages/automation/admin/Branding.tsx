// Company logo: uploaded under Administration > Settings > Company, shown on the sign-in page, the client portal,
// invoice and quote pages, and in email. The server accepts PNG and JPEG only; SVG is converted to PNG here first,
// because SVG can carry script.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ImageOff, Trash2, Upload } from "lucide-react";
import { useRef, useState, type ChangeEvent } from "react";
import { Button, Card, ErrorNote, Loading, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { fmtBytes, fmtDateTime } from "@/lib/format";
import { useInvalidate } from "@/lib/scope";

type Branding = {
  logo: { mime: string; width: number; height: number; size: number; updated_at: string; updated_by: string | null } | null;
  logo_url: string | null;
};

const MAX_BYTES = 1 << 20;
const MAX_W = 1200;
const MAX_H = 400;

/** Renders an SVG file to a PNG at up to 1200 x 400 pixels. Loaded as an image, an SVG runs no script. */
async function svgToPng(file: File): Promise<File> {
  const doc = new DOMParser().parseFromString(await file.text(), "image/svg+xml");
  const svg = doc.documentElement;
  if (svg.nodeName.toLowerCase() !== "svg" || doc.getElementsByTagName("parsererror").length) throw new Error("This SVG file could not be read.");
  const size = (attr: string) => {
    const v = svg.getAttribute(attr) ?? "";
    return /%$/.test(v.trim()) ? NaN : parseFloat(v);
  };
  const box = (svg.getAttribute("viewBox") ?? "").trim().split(/[\s,]+/).map(Number);
  let w = size("width");
  let h = size("height");
  if (!(w > 0 && h > 0)) {
    if (box.length === 4 && box[2] > 0 && box[3] > 0) [w, h] = [box[2], box[3]];
    else [w, h] = [300, 150];
  }
  if (box.length !== 4) svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
  const scale = Math.min(MAX_W / w, MAX_H / h);
  const cw = Math.max(1, Math.round(w * scale));
  const ch = Math.max(1, Math.round(h * scale));
  svg.setAttribute("width", String(cw));
  svg.setAttribute("height", String(ch));
  const url = URL.createObjectURL(new Blob([new XMLSerializer().serializeToString(svg)], { type: "image/svg+xml" }));
  try {
    const img = new Image();
    img.src = url;
    await img.decode();
    const canvas = document.createElement("canvas");
    canvas.width = cw;
    canvas.height = ch;
    canvas.getContext("2d")!.drawImage(img, 0, 0, cw, ch);
    const png = await new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, "image/png"));
    if (!png) throw new Error("This SVG file could not be converted.");
    return new File([png], file.name.replace(/\.svg$/i, "") + ".png", { type: "image/png" });
  } catch (err) {
    throw err instanceof Error && err.message.startsWith("This SVG") ? err : new Error("This SVG file could not be converted. Try exporting it as PNG.");
  } finally {
    URL.revokeObjectURL(url);
  }
}

export function LogoCard() {
  const qc = useQueryClient();
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const input = useRef<HTMLInputElement>(null);
  const { data, error, isLoading } = useQuery({ queryKey: ["branding"], queryFn: () => api.get<Branding>("/branding") });
  const [busy, setBusy] = useState<"upload" | "remove" | null>(null);
  const [saveError, setSaveError] = useState<unknown>(null);

  const done = (next: Branding, message: string) => {
    qc.setQueryData(["branding"], next);
    invalidate("auth-status");
    toast(message);
  };
  const upload = async (e: ChangeEvent<HTMLInputElement>) => {
    let file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setSaveError(null);
    setBusy("upload");
    try {
      if (file.type === "image/svg+xml" || /\.svg$/i.test(file.name)) file = await svgToPng(file);
      else if (!["image/png", "image/jpeg"].includes(file.type)) throw new Error("Choose a PNG, JPEG, or SVG image.");
      if (file.size > MAX_BYTES) throw new Error("The logo is larger than 1 MB.");
      const form = new FormData();
      form.append("file", file);
      done(await api.upload<Branding>("/branding/logo", form), "Logo uploaded");
    } catch (err) {
      setSaveError(new Error(errorMessage(err)));
    } finally {
      setBusy(null);
    }
  };
  const remove = async () => {
    if (!(await confirm({ title: "Remove the logo?", message: "The sign-in page, client portal, invoices, quotes, and email go back to showing your company name only.", confirmLabel: "Remove", danger: true }))) return;
    setSaveError(null);
    setBusy("remove");
    try {
      done(await api.del<Branding>("/branding/logo"), "Logo removed");
    } catch (err) {
      setSaveError(new Error(errorMessage(err)));
    } finally {
      setBusy(null);
    }
  };

  return (
    <Card title="Logo">
      {error ? <ErrorNote error={error} /> : isLoading || !data ? <Loading /> : (
        <div className="space-y-3.5">
          <div className="flex flex-wrap items-center gap-4">
            <div className="flex h-24 w-full max-w-[280px] min-w-0 items-center justify-center rounded-lg border border-ink-200 bg-[repeating-conic-gradient(#f1f2f4_0%_25%,#fff_0%_50%)] bg-[length:16px_16px] p-3">
              {data.logo_url ? <img src={data.logo_url} alt="Company logo" className="max-h-full max-w-full object-contain" />
                : <span className="flex items-center gap-2 text-[13px] text-ink-400"><ImageOff className="size-4" />No logo</span>}
            </div>
            {data.logo && (
              <div className="min-w-0 text-[12.5px] leading-relaxed text-ink-500">
                <div>{data.logo.mime === "image/png" ? "PNG" : "JPEG"} · {data.logo.width} × {data.logo.height} px · {fmtBytes(data.logo.size)}</div>
                <div>Uploaded {fmtDateTime(data.logo.updated_at)}{data.logo.updated_by ? ` by ${data.logo.updated_by}` : ""}</div>
              </div>
            )}
          </div>
          <p className="text-xs leading-relaxed text-ink-500">
            Shown on the sign-in page, the client portal, invoice and quote pages (and their printouts), and at the top of every email.
            PNG, JPEG, or SVG, up to 1 MB; SVG is converted to PNG, and larger images are scaled down to {MAX_W} × {MAX_H} pixels.
          </p>
          <ErrorNote error={saveError} />
          <div className="flex flex-wrap items-center justify-end gap-2 border-t border-ink-100 pt-3.5">
            <input ref={input} type="file" accept="image/png,image/jpeg,image/svg+xml,.svg" className="hidden" onChange={(e) => void upload(e)} />
            {data.logo && <Button icon={Trash2} loading={busy === "remove"} disabled={!!busy} onClick={() => void remove()}>Remove</Button>}
            <Button variant="primary" icon={Upload} loading={busy === "upload"} disabled={!!busy} onClick={() => input.current?.click()}>
              {data.logo ? "Replace logo" : "Upload logo"}
            </Button>
          </div>
        </div>
      )}
    </Card>
  );
}
