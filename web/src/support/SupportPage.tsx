// The support page (docs/remote-access.md "Remote support"): where someone who was given a support code downloads ITKJ
// Remote Support. The code itself is entered in the app, never on this page.
import { useEffect, useState, type ReactNode } from "react";

type Company = { name?: string; phone?: string; email?: string; website?: string; logo_url?: string | null };

type PageView = {
  company: Company;
  enabled: boolean;
  source_url: string;
  /** preparing: the app is being signed again for this server's support address; offered in a minute. */
  app: { published: boolean; preparing?: boolean; version?: string; size?: number; sha256?: string; signed?: boolean; download_url?: string };
};

async function getPage(): Promise<PageView> {
  let res: Response;
  try {
    res = await fetch("/support/v1/page", { credentials: "omit", cache: "no-store", referrerPolicy: "no-referrer" });
  } catch {
    throw new Error("The server could not be reached. Check your internet connection, then try again.");
  }
  const body = await res.json().catch(() => null);
  if (!res.ok || !body) throw new Error("Something went wrong on the server. Try again in a minute.");
  return body as PageView;
}

const isWindows = () => /Windows/i.test(navigator.userAgent);

export default function SupportPage() {
  const [view, setView] = useState<PageView | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    setError(null);
    getPage().then(setView, (e: Error) => setError(e.message));
  };
  useEffect(load, []);

  // The company's logo, when there is one, stands for the page in the browser's tab.
  useEffect(() => {
    if (!view?.company.logo_url) return;
    const icon = document.createElement("link");
    icon.rel = "icon";
    icon.href = view.company.logo_url;
    document.head.appendChild(icon);
    return () => icon.remove();
  }, [view?.company.logo_url]);

  if (error) {
    return (
      <Shell>
        <Notice title="The page could not be loaded">{error}</Notice>
        <button type="button" onClick={load} className={secondaryButton + " mt-4"}>
          Try again
        </button>
      </Shell>
    );
  }
  if (!view) {
    return (
      <Shell>
        <p className="py-10 text-center text-ink-500">Loading…</p>
      </Shell>
    );
  }
  const company = view.company.name || "your support team";
  if (!view.enabled) {
    return (
      <Shell view={view}>
        <Notice title="Remote support is not available right now">
          <ContactLine company={view.company} prefix="To get help, contact" />
        </Notice>
      </Shell>
    );
  }
  return (
    <Shell view={view}>
      <h1 className="text-xl font-semibold text-ink-900">Get help from {company}</h1>
      <p className="mt-2 text-ink-700">
        A technician at {company} gave you a support code. With it, they can see your screen and help you, once you allow
        it.
      </p>

      <Step n={1} title="Download ITKJ Remote Support">
        {view.app.published && view.app.download_url ? (
          <>
            <a href={view.app.download_url} className={primaryButton} download>
              Download for Windows
            </a>
            <p className="mt-2 text-sm text-ink-500">
              Version {view.app.version}
              {view.app.size ? `, ${megabytes(view.app.size)}` : ""}
              {view.app.signed ? ". Signed by " + company + "." : "."}
            </p>
            {!isWindows() && (
              <p className="mt-2 text-sm text-amber-800">
                ITKJ Remote Support runs on Windows. On this computer, ask your technician how else they can help.
              </p>
            )}
          </>
        ) : view.app.preparing ? (
          <>
            <p className="text-ink-700">The app is being prepared for download. Try again in a minute.</p>
            <button type="button" onClick={load} className={secondaryButton + " mt-3"}>Try again</button>
          </>
        ) : (
          <p className="text-ink-700">
            The app is not available to download yet. <ContactLine company={view.company} prefix="Contact" />
          </p>
        )}
      </Step>

      <Step n={2} title="Run it">
        <p className="text-ink-700">
          Open the file you downloaded. Nothing is installed, and nothing keeps running after you close it.
        </p>
      </Step>

      <Step n={3} title="Enter your name and the code">
        <p className="text-ink-700">
          The code has 6 or 9 digits. Then keep the window open: when the technician connects, ITKJ Remote Support asks you
          to accept. You can end the session at any time.
        </p>
      </Step>

      <div className="mt-8 rounded-lg bg-ink-50 p-4 text-sm text-ink-700">
        <p className="font-medium text-ink-900">Only use a code you got from {company}.</p>
        <p className="mt-1">
          Anyone you let connect can see and use your computer. If someone called you unexpectedly and asked you to come
          here, hang up. <ContactLine company={view.company} prefix="If in doubt, call" phoneOnly />
        </p>
        <p className="mt-1">This page is on {window.location.host}.</p>
      </div>
    </Shell>
  );
}

function ContactLine({ company, prefix, phoneOnly }: { company: Company; prefix: string; phoneOnly?: boolean }) {
  if (!company.name) return null;
  if (phoneOnly && !company.phone) return null;
  return (
    <>
      {prefix} {company.name}
      {company.phone ? ` at ${company.phone}` : ""}
      {!phoneOnly && company.email ? `${company.phone ? " or " : " at "}${company.email}` : ""}.
    </>
  );
}

// ---------------------------------------------------------------- layout

function Shell({ view, children }: { view?: PageView; children: ReactNode }) {
  const c = view?.company;
  const [logoFailed, setLogoFailed] = useState(false);
  return (
    <div className="min-h-screen px-4 py-8 sm:py-14">
      <main className="mx-auto max-w-xl">
        <header className="mb-4 flex min-h-8 items-center gap-3">
          {c?.logo_url && !logoFailed ? (
            <img src={c.logo_url} alt={c.name || "Company logo"} className="h-8 max-w-48 object-contain" onError={() => setLogoFailed(true)} />
          ) : c?.name ? (
            <span className="text-base font-semibold text-ink-800">{c.name}</span>
          ) : null}
        </header>
        <div className="rounded-xl border border-ink-200 bg-white p-6 shadow-card">{children}</div>
        <footer className="mt-4 flex flex-wrap justify-between gap-2 px-1 text-xs text-ink-400">
          <span>
            {c?.website && safeWebsite(c.website) ? (
              <a href={safeWebsite(c.website)} rel="noreferrer noopener" target="_blank" className="hover:underline">
                {c.website.replace(/^https?:\/\//, "")}
              </a>
            ) : null}
          </span>
          <span>
            ITKJ Remote Support is free software.{" "}
            <a href={view?.source_url || "https://github.com/Slopapalooza/it-kajigger"} rel="noreferrer noopener" target="_blank" className="hover:underline">
              Source code
            </a>
          </span>
        </footer>
      </main>
    </div>
  );
}

function Notice({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div>
      <h1 className="text-lg font-semibold text-ink-900">{title}</h1>
      <p className="mt-2 text-ink-700">{children}</p>
    </div>
  );
}

function Step({ n, title, children }: { n: number; title: string; children: ReactNode }) {
  return (
    <section className="mt-6">
      <h2 className="mb-2 flex items-center gap-2 font-semibold text-ink-900">
        <span className="flex size-6 items-center justify-center rounded-full bg-brand-100 text-xs font-semibold text-brand-800">{n}</span>
        {title}
      </h2>
      <div className="pl-8">{children}</div>
    </section>
  );
}

const primaryButton =
  "inline-flex items-center justify-center rounded-md bg-brand-600 px-4 py-2 font-medium text-white shadow-sm hover:bg-brand-700";
const secondaryButton =
  "inline-flex items-center justify-center rounded-md border border-ink-300 bg-white px-3 py-1.5 font-medium text-ink-800 hover:bg-ink-50";

function megabytes(bytes: number): string {
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

/** Only web addresses are linked; anything else in the company's website setting is not. */
function safeWebsite(w: string): string | undefined {
  const url = /^https?:\/\//i.test(w) ? w : `https://${w}`;
  try {
    return new URL(url).protocol.startsWith("http") ? url : undefined;
  } catch {
    return undefined;
  }
}
