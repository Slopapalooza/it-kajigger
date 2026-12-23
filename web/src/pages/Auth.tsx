import { useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { KeyRound } from "lucide-react";
import { Navigate, useLocation, useNavigate, useSearchParams } from "react-router";
import { BrandLogo } from "@/components/BrandLogo";
import { Button, cx, ErrorNote, Field, Input, Loading } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { useAuthStatus, useInvalidate } from "@/lib/scope";
import { CopyButton } from "./automation/shared";
import { followedRestore, SetupRestore, setupCodeRefused } from "./SetupRestore";

function AuthFrame({ title, subtitle, children }: { title: string; subtitle: string; children: React.ReactNode }) {
  const status = useAuthStatus();
  // The company logo (Administration › Settings › Company), when one is uploaded.
  const brand = status.data;
  // The pitch on the left follows the mode (single company mode is one organization's own IT).
  const single = status.data?.mode === "single";
  return (
    <div className="flex min-h-screen">
      <div className="hidden w-[44%] flex-col justify-between bg-ink-900 p-10 text-white lg:flex">
        <img src={`${import.meta.env.BASE_URL}logo-on-dark.svg`} alt="IT-Kajigger" className="h-10 w-auto self-start" />
        <div>
          {single ? (
            <>
              <p className="max-w-md text-3xl leading-tight font-semibold tracking-tight">Your organization's tickets, endpoints, and infrastructure in one place.</p>
              <ul className="mt-6 space-y-2 text-[15px] text-ink-300">
                <li>Service desk, self-service portal, and documentation for your IT team</li>
                <li>Endpoint monitoring, patching, scripting, and Defender management</li>
                <li>Live NetBox records next to your devices</li>
              </ul>
            </>
          ) : (
            <>
              <p className="max-w-md text-3xl leading-tight font-semibold tracking-tight">Every client's tickets, endpoints, and infrastructure in one place.</p>
              <ul className="mt-6 space-y-2 text-[15px] text-ink-300">
                <li>Service desk and documentation built for MSPs</li>
                <li>Endpoint monitoring, patching, scripting, and Defender management</li>
                <li>Live NetBox records under each client</li>
              </ul>
            </>
          )}
        </div>
        <p className="text-xs text-ink-500">Open source under the AGPL-3.0 license.</p>
      </div>
      <div className="flex flex-1 items-center justify-center bg-ink-50 p-6">
        <div className="w-full max-w-sm">
          {brand?.logo_url ? (
            <div className="mb-6"><BrandLogo src={brand.logo_url} alt={brand.company_name ?? ""} className="max-h-14 max-w-[240px]" /></div>
          ) : (
            <img src={`${import.meta.env.BASE_URL}logo.svg`} alt="IT-Kajigger" className="mb-6 h-9 w-auto lg:hidden" />
          )}
          <h1 className="text-2xl font-semibold text-ink-900">{title}</h1>
          <p className="mt-1 mb-6 text-sm text-ink-500">{subtitle}</p>
          {children}
        </div>
      </div>
    </div>
  );
}

/** Shows the setup code on the server, and says how to open the first-run page again (docs/self-update.md, section 11). */
const SETUP_COMMAND = "docker compose exec kajigger /app/kajigger setup-code";

function SetupCommand() {
  return (
    <div className="mt-1.5 flex items-center gap-2">
      <code className="min-w-0 flex-1 rounded bg-ink-100 px-2 py-1 font-mono text-[12px] [overflow-wrap:anywhere] text-ink-800">{SETUP_COMMAND}</code>
      <CopyButton text={SETUP_COMMAND} />
    </div>
  );
}

// The server reports a failed single sign-on with a code (server/internal/core/sso.go). Only these sentences are
// shown: anyone can send a link to this page, so text from the address is never displayed. Unknown codes are ignored.
const ssoErrors: Record<string, string> = {
  not_configured: "Single sign-on is not set up.",
  unreachable: "The identity provider could not be reached. Try again, or sign in with a password.",
  expired: "The sign-in took too long or was started in another browser. Try again.",
  bad_state: "The sign-in could not be verified. Try again.",
  idp_refused: "The identity provider refused the sign-in.",
  bad_client: "The identity provider did not accept the sign-in code. Check the client ID and secret in the single sign-on settings.",
  bad_token: "The identity provider's answer could not be verified.",
  no_subject: "The identity provider's answer had no subject.",
  failed: "Something went wrong while signing you in.",
  disabled: "Your IT-Kajigger account is disabled.",
  no_email: "The identity provider did not send an email address, so the account cannot be matched.",
  unconfirmed_email: "Your email address could not be confirmed with the identity provider. Ask an administrator to add your email domain to the single sign-on settings.",
  no_account: "There is no IT-Kajigger account for your email address. Ask an administrator to add you.",
  unverified_email: "The identity provider says your email address is not verified. Verify it there, then sign in again.",
  linked_elsewhere: "Your IT-Kajigger account is already linked to another identity at this identity provider. Ask an administrator to unlink it.",
  refused: "Single sign-on did not sign you in. Ask an administrator.",
};

export function Login() {
  const status = useAuthStatus();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [needCode, setNeedCode] = useState(false);
  const [params] = useSearchParams();
  const location = useLocation();
  const [error, setError] = useState<unknown>(() => {
    const code = params.get("sso_error") ?? "";
    return Object.hasOwn(ssoErrors, code) ? new Error(ssoErrors[code]) : null;
  });
  const [busy, setBusy] = useState(false);
  const sso = status.data?.sso;
  const from = (location.state as { from?: string } | null)?.from;
  // Only a path inside this app ("//host" would leave it).
  const next = from && from.startsWith("/") && !from.startsWith("//") ? from : "/";

  if (status.isLoading) return <Loading />;
  if (status.data?.needs_setup) return <Navigate to="/setup" replace />;
  if (status.data?.user) return <Navigate to={next} replace />;

  const ssoStart = () => {
    window.location.href = "/api/v1/auth/sso/start?next=" + encodeURIComponent(next);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.post("/auth/login", { email, password, code });
      // Nothing cached for an earlier session on this tab may show to the technician who just signed in.
      qc.removeQueries({ predicate: (q) => q.queryKey[0] !== "auth-status" });
      // The next page reads the signed-in user from this query: wait for it, or that page sees the old "signed out"
      // answer and sends the technician back here.
      await qc.refetchQueries({ queryKey: ["auth-status"] });
      navigate(next);
    } catch (err) {
      if (err instanceof ApiError && err.code === "totp_required") setNeedCode(true);
      else setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthFrame title="Sign in" subtitle={status.data?.company_name ? `Technician access for ${status.data.company_name}` : "Technician access"}>
      {import.meta.env.MODE === "demo" && (
        <p className="mb-4 rounded-md bg-brand-50 px-3 py-2 text-[13px] text-brand-900">Demo: any email and password signs you in again.</p>
      )}
      {status.data?.maintenance && (
        <p className="mb-4 rounded-md bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
          Maintenance mode: {status.data.maintenance.reason}. You can sign in and look around, but nothing can be changed until it ends.
        </p>
      )}
      {status.data?.setup_closed && (
        <div className="mb-4 rounded-md bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
          This server was set up before, but it has no accounts now, so nobody can sign in. To set it up again, run this in the deployment folder on the server:
          <SetupCommand />
        </div>
      )}
      {sso?.enabled && (
        <>
          <Button variant="primary" icon={KeyRound} className="w-full" onClick={ssoStart}>Sign in with {sso.label}</Button>
          <div className="my-5 flex items-center gap-3 text-[12px] text-ink-400">
            <span className="h-px flex-1 bg-ink-200" />
            {sso.password_login === "admins" ? "Administrators can also use a password" : "or use your password"}
            <span className="h-px flex-1 bg-ink-200" />
          </div>
        </>
      )}
      <form onSubmit={submit} className="space-y-4">
        <Field label="Email">
          <Input type="email" autoComplete="username" autoFocus={!sso?.enabled} required value={email} onChange={(e) => setEmail(e.target.value)} />
        </Field>
        <Field label="Password">
          <Input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
        </Field>
        {needCode && (
          <Field label="Authenticator code" hint="Enter the 6-digit code from your authenticator app.">
            <Input inputMode="numeric" autoComplete="one-time-code" autoFocus value={code} onChange={(e) => setCode(e.target.value)} />
          </Field>
        )}
        <ErrorNote error={error} />
        <Button type="submit" variant={sso?.enabled ? "secondary" : "primary"} loading={busy} className="w-full">Sign in</Button>
      </form>
    </AuthFrame>
  );
}

/** Asks for the setup code before anything else on the first-run page: only someone with access to the server has it. */
function SetupCodeForm({ refused, onCode }: { refused: unknown; onCode: (code: string) => void }) {
  const invalidate = useInvalidate();
  const [value, setValue] = useState("");
  const [error, setError] = useState<unknown>(refused);
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    // As the server reads it: any case, with or without the dashes. Other characters cannot go in a header.
    const code = value.toUpperCase().replace(/[^0-9A-Z]/g, "");
    setBusy(true);
    setError(null);
    try {
      await api("/setup/restore", { setupCode: code });
      onCode(code);
    } catch (err) {
      setError(err);
      if (err instanceof ApiError && err.status === 409) invalidate("auth-status"); // set up in the meantime
    } finally {
      setBusy(false);
    }
  };
  return (
    <form onSubmit={submit} className="space-y-4">
      {import.meta.env.MODE === "demo" && (
        <p className="rounded-md bg-brand-50 px-3 py-2 text-[13px] text-brand-900">Demo: any code opens this page.</p>
      )}
      <Field label="Setup code" required>
        <Input required autoFocus autoComplete="off" spellCheck={false} value={value} onChange={(e) => setValue(e.target.value)} placeholder="XXXX-XXXX-XXXX" className="font-mono" />
      </Field>
      <div className="text-[13px] text-ink-600">
        The install script shows the code when it ends, and it is in the server's log. To see it again, run this in the deployment folder on the server:
        <SetupCommand />
      </div>
      <ErrorNote error={error} />
      <Button type="submit" variant="primary" loading={busy} className="w-full">Continue</Button>
    </form>
  );
}

export function Setup() {
  const status = useAuthStatus();
  const invalidate = useInvalidate();
  const navigate = useNavigate();
  const [form, setForm] = useState({ company: "", name: "", email: "", password: "", mode: "msp" as "single" | "msp" });
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [path, setPath] = useState<"new" | "restore">(() => (followedRestore() ? "restore" : "new"));
  const [restoring, setRestoring] = useState(() => !!followedRestore());
  const [code, setCode] = useState("");
  const [refused, setRefused] = useState<unknown>(null);

  if (status.isLoading) return <Loading />;
  // A restore started here carries on through the switch to the restored server, which has users. The demo shows
  // the page on its own address.
  if (status.data && !status.data.needs_setup && !restoring && import.meta.env.MODE !== "demo") return <Navigate to="/login" replace />;

  // The server no longer takes the code (a new one was made on its command line): ask again.
  const askAgain = (e: unknown) => {
    setRefused(e);
    setCode("");
  };
  // A restore under way is followed without the code.
  if (!code && !restoring) {
    return (
      <AuthFrame title="Welcome to IT-Kajigger" subtitle="Enter this server's setup code to create the first administrator or restore a backup.">
        <SetupCodeForm refused={refused} onCode={setCode} />
      </AuthFrame>
    );
  }

  const set = (k: keyof typeof form) => (e: React.ChangeEvent<HTMLInputElement>) => setForm({ ...form, [k]: e.target.value });
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api("/auth/setup", { method: "POST", body: form, setupCode: code });
      invalidate("auth-status");
      navigate("/");
    } catch (err) {
      if (setupCodeRefused(err)) askAgain(err);
      else setError(err);
    } finally {
      setBusy(false);
    }
  };

  const choose = !restoring && (
    <div className="mb-5 grid grid-cols-2 gap-1 rounded-lg bg-ink-100 p-1" role="tablist" aria-label="How to set up this server">
      {([["new", "New server"], ["restore", "Restore a backup"]] as const).map(([value, text]) => (
        <button
          key={value} type="button" role="tab" aria-selected={path === value} onClick={() => setPath(value)}
          className={cx("rounded-md px-2 py-1.5 text-[13px] font-medium transition-colors", path === value ? "bg-white text-ink-900 shadow-sm" : "text-ink-600 hover:text-ink-900")}
        >
          {text}
        </button>
      ))}
    </div>
  );

  if (path === "restore") {
    return (
      <AuthFrame title="Restore from a backup" subtitle="Set this server up from a backup of another IT-Kajigger server, with its data and accounts.">
        {choose}
        <SetupRestore code={code} onRun={(id) => setRestoring(!!id)} onCodeRefused={askAgain} />
      </AuthFrame>
    );
  }

  return (
    <AuthFrame title="Welcome to IT-Kajigger" subtitle="Create the first administrator account to get started.">
      {choose}
      <form onSubmit={submit} className="space-y-4">
        {/* Not a Field: a <label> around these buttons would turn a click on its text into a click on the first one. */}
        <div>
          <span id="setup-mode" className="mb-1 block text-[13px] font-medium text-ink-700">How will you use IT-Kajigger?</span>
          <div className="grid gap-2 sm:grid-cols-2" role="radiogroup" aria-labelledby="setup-mode">
            {([
              ["single", "My own organization", "Internal IT for one company"],
              ["msp", "Client companies", "A managed service provider (MSP)"],
            ] as const).map(([value, title, sub]) => (
              <button
                key={value} type="button" role="radio" aria-checked={form.mode === value} onClick={() => setForm({ ...form, mode: value })}
                className={cx("rounded-lg border px-3 py-2 text-left transition-colors", form.mode === value ? "border-brand-400 bg-brand-50 ring-1 ring-brand-400" : "border-ink-200 hover:bg-ink-50")}
              >
                <span className="block text-[13.5px] font-medium text-ink-900">{title}</span>
                <span className="block text-[12px] text-ink-500">{sub}</span>
              </button>
            ))}
          </div>
          <span className="mt-1 block text-xs text-ink-500">You can change this later under Administration › Settings › Operating mode.</span>
        </div>
        <Field label={form.mode === "single" ? "Your company" : "Your company (the MSP)"}>
          <Input value={form.company} onChange={set("company")} placeholder={form.mode === "single" ? "Acme Manufacturing" : "Acme IT Services"} />
        </Field>
        <Field label="Your name" required>
          <Input required value={form.name} onChange={set("name")} autoComplete="name" />
        </Field>
        <Field label="Email" required>
          <Input type="email" required value={form.email} onChange={set("email")} autoComplete="username" />
        </Field>
        <Field label="Password" required hint="At least 12 characters.">
          <Input type="password" required minLength={12} value={form.password} onChange={set("password")} autoComplete="new-password" />
        </Field>
        <ErrorNote error={error} />
        <Button type="submit" variant="primary" loading={busy} className="w-full">Create account</Button>
      </form>
    </AuthFrame>
  );
}
