// Single sign-on (OpenID Connect) for technicians. Administrators only.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, KeyRound, PlugZap, XCircle } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { TagsInput } from "@/components/form";
import { Badge, Button, Card, ErrorNote, Field, HelpTip, Input, Loading, PageHeader, Select, Switch, useFeedback } from "@/components/ui";
import { api, errorMessage, noPage, type List } from "@/lib/api";
import { useInvalidate } from "@/lib/scope";
import { Note } from "@/pages/billing/common";
import { AdminOnly, CopyField, isJsonEqual, Segmented, StringList, useUnsavedGuard } from "../shared";
import type { Role } from "./Users";

type Config = {
  enabled: boolean; issuer: string; client_id: string; label: string; allowed_domains: string[];
  auto_create: boolean; default_role_id: number; password_login: "all" | "admins";
  /** acr values (exact match) that count as a multifactor sign-in for admin access approvals. */
  mfa_acr_values: string[];
  /** upn or preferred_username stands in for a missing email claim (the server resolves the default per provider). */
  username_as_email: boolean;
};

/** The server's limits for mfa_acr_values. */
const ACR_MAX = 20;
const ACR_MAX_LEN = 512;
type View = { config: Config; has_client_secret: boolean; callback_url: string; start_url: string };
type Form = Config & { client_secret: string };

const fromView = (v: View): Form => ({ ...v.config, allowed_domains: v.config.allowed_domains ?? [], mfa_acr_values: v.config.mfa_acr_values ?? [], password_login: v.config.password_login === "admins" ? "admins" : "all", username_as_email: !!v.config.username_as_email, client_secret: "" });

function SSOPage() {
  const qc = useQueryClient();
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const { data, error, isLoading } = useQuery({ queryKey: ["sso-settings"], queryFn: () => api.get<View>("/sso/settings") });
  const roles = useQuery({ queryKey: ["list", "/roles"], queryFn: () => api.get<List<Role>>("/roles") });
  const [form, setForm] = useState<Form | null>(null);
  const [busy, setBusy] = useState(false);
  const [saveError, setSaveError] = useState<unknown>(null);
  const [testing, setTesting] = useState(false);
  const [test, setTest] = useState<{ ok: boolean; error?: string; authorization_endpoint?: string } | null>(null);

  useEffect(() => {
    if (data && !form) setForm(fromView(data));
  }, [data]); // eslint-disable-line react-hooks/exhaustive-deps
  const dirty = !!data && !!form && !isJsonEqual(form, fromView(data));
  useUnsavedGuard(dirty);
  if (noPage(error, data)) return <ErrorNote error={error} />;
  if (isLoading || !data || !form) return <Loading />;
  const set = (patch: Partial<Form>) => { setForm((f) => (f ? { ...f, ...patch } : f)); setSaveError(null); };
  const assignable = (roles.data?.items ?? []).filter((r) => r.builtin !== "admin");
  const setAcrs = (next: string[]) => {
    const v = next.map((x) => x.trim());
    if (v.some((x) => x.length > ACR_MAX_LEN)) return setSaveError(new Error(`An acr value can be at most ${ACR_MAX_LEN} characters.`));
    if (v.length > ACR_MAX) return setSaveError(new Error(`At most ${ACR_MAX} acr values.`));
    set({ mfa_acr_values: v });
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (form.enabled && (!form.issuer.trim() || !form.client_id.trim())) return setSaveError(new Error("Enter the issuer and client ID before turning single sign-on on."));
    if (form.enabled && !data.has_client_secret && !form.client_secret.trim()) return setSaveError(new Error("Enter the client secret."));
    setBusy(true);
    try {
      const { client_secret, ...config } = form;
      const next = await api.put<View>("/sso/settings", { ...config, ...(client_secret.trim() ? { client_secret } : {}) });
      qc.setQueryData(["sso-settings"], next);
      setForm(fromView(next));
      invalidate("auth-status");
      toast("Single sign-on settings saved");
    } catch (err) {
      setSaveError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  const runTest = async () => {
    setTesting(true);
    setTest(null);
    try {
      setTest(await api.post("/sso/test", { issuer: form.issuer }));
    } catch (e) {
      setTest({ ok: false, error: errorMessage(e) });
    } finally {
      setTesting(false);
    }
  };

  return (
    <>
      <PageHeader icon={KeyRound} title="Single sign-on" subtitle="Technicians sign in with your identity provider: Microsoft Entra ID, Google Workspace, Okta, or any OpenID Connect provider." />
      <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_340px]">
        <Card title="Identity provider" actions={data.config.enabled ? <Badge tone="green" dot>On</Badge> : <Badge tone="gray" dot>Off</Badge>}>
          <form onSubmit={submit} className="space-y-4">
            <Switch checked={form.enabled} onChange={(enabled) => set({ enabled })} label="Offer single sign-on on the sign-in page" />
            <div className="grid gap-x-4 gap-y-3.5 sm:grid-cols-2">
              <Field label="Issuer" className="sm:col-span-2" hint="Entra ID: https://login.microsoftonline.com/<tenant ID>/v2.0. Google: https://accounts.google.com.">
                <Input value={form.issuer} spellCheck={false} placeholder="https://login.microsoftonline.com/…/v2.0" onChange={(e) => set({ issuer: e.target.value })} />
              </Field>
              <Field label="Client ID" hint="The application (client) ID of the app you registered.">
                <Input value={form.client_id} spellCheck={false} autoComplete="off" onChange={(e) => set({ client_id: e.target.value })} />
              </Field>
              <Field label="Client secret" hint={data.has_client_secret ? "A secret is saved. Enter a new one only to replace it." : "Stored encrypted and never shown again."}>
                <Input type="password" value={form.client_secret} autoComplete="new-password" placeholder={data.has_client_secret ? "Saved" : ""} onChange={(e) => set({ client_secret: e.target.value })} />
              </Field>
              <Field label="Button text" hint={`The sign-in page shows "Sign in with ${form.label.trim() || "single sign-on"}".`}>
                <Input value={form.label} maxLength={40} placeholder="Microsoft" onChange={(e) => set({ label: e.target.value })} />
              </Field>
            </div>
            <div className="space-y-3 rounded-lg border border-ink-200 p-3.5">
              <div>
                <span className="mb-1 block text-[13px] font-medium text-ink-700">
                  Your email domains
                  <HelpTip className="ml-1">Addresses in these domains count as belonging to the person when the provider does not say whether the email is verified (Entra ID never does). An email the provider marks as not verified is always refused.</HelpTip>
                </span>
                <StringList value={form.allowed_domains} onChange={(allowed_domains) => set({ allowed_domains })} placeholder="example.com" addLabel="Add domain"
                  validate={(v) => (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(v.replace(/^@/, "")) ? null : "Enter a domain such as example.com")} />
                <p className="mt-1 text-xs text-ink-500">Existing technicians are matched by email the first time they sign in. A technician already linked to another identity at this provider is refused until you unlink it under Technicians.</p>
              </div>
              <div>
                <Switch checked={form.username_as_email} onChange={(username_as_email) => set({ username_as_email })} label="Match by user name when the provider sends no email" />
                <p className="mt-1 text-xs text-ink-500">
                  Uses the <span className="font-mono text-[12px]">upn</span> or <span className="font-mono text-[12px]">preferred_username</span> claim, and only for your email domains. Turn it on only if people cannot choose their own user name at the provider. Entra ID accounts without a mailbox need it.
                </p>
              </div>
              <Switch checked={form.auto_create} onChange={(auto_create) => set({ auto_create })} label="Create technicians automatically for people in these domains" />
              {form.auto_create && (
                <Field label="Role for new technicians">
                  <Select value={form.default_role_id || assignable.find((r) => r.builtin === "readonly")?.id || 0} onChange={(e) => set({ default_role_id: Number(e.target.value) })}>
                    {assignable.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
                  </Select>
                </Field>
              )}
            </div>
            <div>
              <span className="mb-1 block text-[13px] font-medium text-ink-700">Password sign-in</span>
              <Segmented value={form.password_login} label="Password sign-in" onChange={(password_login) => set({ password_login })}
                options={[{ value: "all", label: "Everyone with a password" }, { value: "admins", label: "Administrators only" }]} />
              <p className="mt-1 text-xs text-ink-500">
                {form.password_login === "admins"
                  ? "Technicians must use single sign-on. Administrators keep their passwords as a way in if the identity provider is down."
                  : "Technicians with a password can use either. Technicians created by single sign-on have no password."}
              </p>
            </div>
            <div>
              <span className="mb-1 block text-[13px] font-medium text-ink-700">
                <span id="sso-mfa-acr">Multifactor sign-in context (acr) values</span>
                <HelpTip className="ml-1">
                  Values of the acr claim your identity provider sends when the sign-in used multifactor. A technician who signs in with single sign-on needs one of these, or an amr claim showing two factors, to approve admin access.
                </HelpTip>
              </span>
              <div role="group" aria-labelledby="sso-mfa-acr" aria-describedby="sso-mfa-acr-help">
                <TagsInput value={form.mfa_acr_values} onChange={setAcrs} placeholder={form.mfa_acr_values.length >= ACR_MAX ? `The limit is ${ACR_MAX} values` : "Type an acr value and press Enter"} />
              </div>
              <p id="sso-mfa-acr-help" className="mt-1 text-xs text-ink-500">
                Matched exactly, including case. Up to {ACR_MAX} values ({form.mfa_acr_values.length} now).
              </p>
            </div>
            <ErrorNote error={saveError} />
            <div className="flex items-center justify-end gap-2 border-t border-ink-100 pt-3.5">
              {dirty && <Button onClick={() => { setForm(fromView(data)); setSaveError(null); }}>Discard</Button>}
              <Button variant="primary" type="submit" loading={busy} disabled={!dirty}>Save</Button>
            </div>
          </form>
        </Card>
        <div className="space-y-4">
          <Card title="Register the app">
            <div className="space-y-3 text-[13px] leading-relaxed text-ink-600">
              <p>Create an app (Entra ID: App registrations, platform "Web") with this redirect URI, then copy its client ID and a client secret here.</p>
              <CopyField label="Redirect URI" value={data.callback_url} />
              <p>The app needs the <span className="font-mono text-[12px]">openid</span>, <span className="font-mono text-[12px]">profile</span>, and <span className="font-mono text-[12px]">email</span> scopes.</p>
            </div>
          </Card>
          <Card title="Second factor for admin access">
            <div className="space-y-2 text-[13px] leading-relaxed text-ink-600">
              <p>
                Approving technician sign-ins, starting Technician Mode, and some other admin access actions need a sign-in with a second factor.
                A single sign-on counts only when the provider reports it as multifactor: an <span className="font-mono text-[12px]">amr</span> of{" "}
                <span className="font-mono text-[12px]">mfa</span> or of two kinds of method, the standard multifactor <span className="font-mono text-[12px]">acr</span>,
                or an <span className="font-mono text-[12px]">acr</span> value listed on the left.
              </p>
              <p>If your provider enforces multifactor but does not send that claim, those technicians also need an authenticator code in IT-Kajigger.</p>
            </div>
          </Card>
          <Card title="Test">
            <div className="space-y-3 text-[13px] text-ink-600">
              <p>Checks that the issuer answers with its OpenID Connect configuration.</p>
              <Button icon={PlugZap} loading={testing} disabled={!form.issuer.trim()} onClick={() => void runTest()}>Test the issuer</Button>
              {test && (test.ok
                ? <Note tone="green"><span className="flex items-start gap-2"><CheckCircle2 className="mt-0.5 size-4 shrink-0" /><span className="min-w-0 break-words">The issuer answered. Sign-in goes to {test.authorization_endpoint}.</span></span></Note>
                : <Note tone="red"><span className="flex items-start gap-2"><XCircle className="mt-0.5 size-4 shrink-0" /><span className="min-w-0 break-words">{test.error}</span></span></Note>)}
              <p>To try the whole sign-in, open the sign-in page in a private window after saving.</p>
            </div>
          </Card>
        </div>
      </div>
    </>
  );
}

export default function SSO() {
  return <AdminOnly><SSOPage /></AdminOnly>;
}
