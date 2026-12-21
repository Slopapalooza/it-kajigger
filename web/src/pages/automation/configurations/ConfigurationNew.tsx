// A new configuration: pick its type, then fill in its form. Saving opens its page, where it can be added to a policy.
import { ArrowLeft, Settings2 } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { Button, Card, cx, EmptyState, ErrorNote, PageHeader, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { CONFIG_TYPES, useCanEditConfigurations, type ConfigType, type Configuration } from "@/lib/configurations";
import { useInvalidate, useMode, useScope } from "@/lib/scope";
import { useUnsavedGuard } from "../shared";
import { blankForm, CommonFields, payloadOf, problemsOf, SettingsFields, type ConfigForm, type SetForm } from "./forms";

function BackLink() {
  const scope = useScope();
  return (
    <Link to={scope.to("/configurations")} className="mb-3 inline-flex items-center gap-1.5 text-[13px] font-medium text-ink-500 hover:text-ink-900">
      <ArrowLeft className="size-3.5" /> Configurations
    </Link>
  );
}

function TypeGrid({ onPick }: { onPick: (t: ConfigType) => void }) {
  return (
    <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
      {(Object.entries(CONFIG_TYPES) as [ConfigType, (typeof CONFIG_TYPES)[ConfigType]][]).map(([t, def]) => (
        <button
          key={t}
          type="button"
          onClick={() => onPick(t)}
          className="flex items-start gap-3 rounded-xl border border-ink-200 bg-white p-4 text-left shadow-card transition-colors hover:border-brand-300 hover:bg-brand-50/40 focus-visible:ring-2 focus-visible:ring-brand-500 focus-visible:outline-none"
        >
          <span className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-brand-50 text-brand-700"><def.icon className="size-5" aria-hidden /></span>
          <span className="min-w-0">
            <span className="block text-sm font-semibold text-ink-900">{def.label}</span>
            <span className="mt-0.5 block text-[12.5px] text-ink-500">{def.blurb}</span>
            <span className="mt-1.5 block text-[11.5px] font-medium tracking-wide text-ink-400 uppercase">{def.scope === "user" ? "For each user" : "For the device"}</span>
          </span>
        </button>
      ))}
    </div>
  );
}

function Form({ type }: { type: ConfigType }) {
  const scope = useScope();
  const navigate = useNavigate();
  const invalidate = useInvalidate();
  const { single } = useMode();
  const { toast } = useFeedback();
  const [form, setFormState] = useState<ConfigForm>(() => blankForm(type, scope.clientId ?? undefined));
  const [touched, setTouched] = useState(false);
  const [showErrors, setShowErrors] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const guard = useUnsavedGuard(touched);
  const set: SetForm = (fn) => { setTouched(true); setFormState(fn); };
  const problems = problemsOf(form, { single, hasPassword: false });
  const def = CONFIG_TYPES[type];

  const submit = async () => {
    setShowErrors(true);
    if (Object.keys(problems).length) return setError(new Error("Fix the highlighted fields first."));
    setBusy(true);
    setError(null);
    try {
      const c = await api.post<Configuration>("/rmm/configurations", payloadOf(form, { single, create: true }));
      toast(`${c.name} created. Add it to a policy to apply it.`);
      invalidate("list");
      guard.bypass(() => navigate(scope.to(`/configurations/${c.id}?tab=used-by`)));
    } catch (e) {
      setError(new Error(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={(e) => { e.preventDefault(); void submit(); }}>
      <PageHeader icon={def.icon} title={`New ${def.label.toLowerCase()}`} subtitle={def.blurb} />
      <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_380px]">
        <Card title="Settings" className="min-w-0">
          <SettingsFields form={form} set={set} problems={showErrors ? problems : {}} storedPassword={false} />
        </Card>
        <Card title="General" className="min-w-0">
          <CommonFields form={form} set={set} problems={showErrors ? problems : {}} />
        </Card>
      </div>
      <ErrorNote error={error} className="mt-4" />
      <div className="mt-4 flex flex-wrap items-center gap-2">
        <Button variant="primary" type="submit" loading={busy}>Create configuration</Button>
        <Button onClick={() => navigate(scope.to("/configurations/new"))}>Choose another type</Button>
        <span className="text-[12.5px] text-ink-500">Nothing reaches devices until a policy lists it.</span>
      </div>
    </form>
  );
}

export default function ConfigurationNew() {
  const [params, setParams] = useSearchParams();
  const canEdit = useCanEditConfigurations();
  const type = params.get("type") as ConfigType | null;
  if (!canEdit) {
    return (
      <>
        <BackLink />
        <EmptyState icon={Settings2} title="You cannot create configurations">Creating configurations needs the Edit automation permission and access to all clients.</EmptyState>
      </>
    );
  }
  if (type && CONFIG_TYPES[type]) {
    return (
      <>
        <BackLink />
        <Form key={type} type={type} />
      </>
    );
  }
  return (
    <>
      <BackLink />
      <PageHeader icon={Settings2} title="New configuration" subtitle="Choose what it sets. Each configuration has one type." />
      <div className={cx("max-w-5xl")}>
        <TypeGrid onPick={(t) => setParams({ type: t })} />
      </div>
    </>
  );
}
