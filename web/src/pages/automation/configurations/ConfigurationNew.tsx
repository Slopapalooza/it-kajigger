// A new configuration: its name and description, then the sections it configures (Wi-Fi networks, Chrome and Edge,
// Taskbar and Start). Saving opens its page, where it can be added to a policy.
import { ArrowLeft, Settings2 } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { Button, EmptyState, ErrorNote, PageHeader, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { CONFIG_TYPES, useCanEditConfigurations, type ConfigType, type Configuration } from "@/lib/configurations";
import { useInvalidate, useMode, useScope } from "@/lib/scope";
import { useUnsavedGuard } from "../shared";
import { BundleEditor, pickSection } from "./editor";
import { blankForm, newPart, payloadOf, problemCount, problemsOf, type ConfigForm, type SetForm } from "./forms";

function BackLink() {
  const scope = useScope();
  return (
    <Link to={scope.to("/configurations")} className="mb-3 inline-flex items-center gap-1.5 text-[13px] font-medium text-ink-500 hover:text-ink-900">
      <ArrowLeft className="size-3.5" /> Configurations
    </Link>
  );
}

function Form() {
  const scope = useScope();
  const navigate = useNavigate();
  const invalidate = useInvalidate();
  const { single } = useMode();
  const { toast } = useFeedback();
  const [params, setParams] = useSearchParams();
  // ?type=wifi starts with one part of that type.
  const [form, setFormState] = useState<ConfigForm>(() => {
    const f = blankForm(scope.clientId ?? undefined);
    const t = params.get("type") as ConfigType | null;
    return t && CONFIG_TYPES[t] ? { ...f, parts: [newPart(t)] } : f;
  });
  const [touched, setTouched] = useState(false);
  const [showErrors, setShowErrors] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const guard = useUnsavedGuard(touched);
  const set: SetForm = (fn) => { setTouched(true); setFormState(fn); };
  const problems = problemsOf(form, { single });
  const section = pickSection(params.get("section") ?? params.get("type"), form);

  const submit = async () => {
    setShowErrors(true);
    if (problemCount(problems)) return setError(new Error("Fix the highlighted fields first. Sections with a red dot need attention."));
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
      <PageHeader icon={Settings2} title="New configuration"
        subtitle="Name it, then configure the sections it should set. Devices leave every section you do not configure alone." />
      <BundleEditor
        form={form}
        set={set}
        problems={showErrors ? problems : { general: {}, parts: {} }}
        canEdit
        section={section}
        onSection={(s) => setParams((p) => { const n = new URLSearchParams(p); n.set("section", s); n.delete("type"); return n; }, { replace: true })}
      />
      <ErrorNote error={error} className="mt-4" />
      <div className="mt-4 flex flex-wrap items-center gap-2">
        <Button variant="primary" type="submit" loading={busy}>Create configuration</Button>
        <span className="text-[12.5px] text-ink-500">Nothing reaches devices until a policy lists it.</span>
      </div>
    </form>
  );
}

export default function ConfigurationNew() {
  const canEdit = useCanEditConfigurations();
  if (!canEdit) {
    return (
      <>
        <BackLink />
        <EmptyState icon={Settings2} title="You cannot create configurations">Creating configurations needs the Edit automation permission and access to all clients.</EmptyState>
      </>
    );
  }
  return (
    <>
      <BackLink />
      <Form />
    </>
  );
}
