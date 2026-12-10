// Admin access rules: one line per rule that reads as a sentence: what it decides, for what, for whom, where, and
// whether it is in force. Broad matches and UAC prompts are said in words next to the rule.
import { AlertTriangle, ListChecks, Plus } from "lucide-react";
import { Link } from "react-router";
import { DataTable, useList, type Column } from "@/components/table";
import { Button, cx, EmptyState, PageHeader, Select } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { fmtDate } from "@/lib/format";
import { useCanEdit, useScope } from "@/lib/scope";
import { useParam } from "@/pages/rmm/lists";
import { jitApi, PERM, type RuleRow } from "./api";
import { JitNav } from "./JitNav";
import { ActionBadge, forceState, isAutomatic, matchPhrase, pendingRevision, scopeText, whoPhrase } from "./ruleParts";
import { PlainText, When } from "./shared";

const FILTERS = [
  { id: "published", label: "Published rules" },
  { id: "in_review", label: "In review" },
  { id: "draft", label: "Drafts" },
  { id: "archived", label: "Archived" },
  { id: "all", label: "All rules" },
];

const FORCE_TEXT: Record<string, string> = { green: "text-green-700", yellow: "text-amber-800", red: "text-red-700", gray: "text-ink-600" };

export default function Rules() {
  const scope = useScope();
  const canAuthor = useCanEdit(PERM.policy);
  const [stateParam, setState] = useParam("state", "published");
  const state = FILTERS.some((f) => f.id === stateParam) ? stateParam : "published";
  const list = useList<RuleRow>(jitApi.rulesPath, { ...scope.query, state: state === "all" ? "" : state }, { sort: "-updated_at" });

  const columns: Column<RuleRow>[] = [
    {
      key: "name", header: "Rule", sort: true,
      cell: (r) => {
        const what = r.body ? matchPhrase(r.body) : null;
        // A broader match makes deny and security review rules stricter, not looser: no warning for those.
        const broad = r.action === "deny" || r.action === "security_review" ? [] : what?.broad ?? [];
        return (
          <div className="max-w-md min-w-48">
            <div className="font-medium text-ink-900"><PlainText value={r.name} /></div>
            {what && <div className="text-[12.5px] text-ink-600">{what.text}</div>}
            {broad.map((b) => (
              <div key={b} className="flex items-center gap-1 text-[12px] text-amber-800"><AlertTriangle className="size-3 shrink-0" aria-hidden />Matches {b}</div>
            ))}
          </div>
        );
      },
    },
    {
      key: "action", header: "Decision",
      cell: (r) => {
        const uac = (r.routes ?? r.body?.routes)?.includes("native_uac");
        return (
          <div className="min-w-36 space-y-0.5">
            <ActionBadge action={r.action} />
            {r.body?.offline && <div className="text-[12px] text-ink-600">Also when the device is offline</div>}
            {uac && (isAutomatic(r.action)
              ? <div className="flex items-start gap-1 text-[12px] text-amber-800"><AlertTriangle className="mt-0.5 size-3 shrink-0" aria-hidden />UAC prompts: a technician decides</div>
              : <div className="text-[12px] text-ink-600">Also covers UAC prompts</div>)}
          </div>
        );
      },
    },
    {
      key: "scope", header: "Where",
      cell: (r) => (
        <div className="min-w-32">
          <div>{scopeText(r)}</div>
          {r.body && <div className="text-[12px] text-ink-600">{whoPhrase(r.body)}</div>}
        </div>
      ),
    },
    {
      key: "state", header: "In force",
      cell: (r) => {
        const f = forceState(r);
        const pending = pendingRevision(r);
        const review = r.body?.review_date;
        const overdue = !!review && r.state !== "archived" && new Date(review).getTime() < Date.now();
        return (
          <div className="min-w-36 text-[13px]">
            <div className={cx("flex items-center gap-1 font-medium", FORCE_TEXT[f.tone])}><f.icon className="size-3.5 shrink-0" aria-hidden />{f.label}</div>
            {f.why && <div className="text-[12px] text-ink-600">{f.why}</div>}
            {pending && <div className="text-[12px] text-ink-600">{pending}</div>}
            {overdue && <div className="text-[12px] font-medium text-red-700">Review overdue since {fmtDate(review)}</div>}
          </div>
        );
      },
    },
    { key: "updated_at", header: "Changed", sort: true, className: "max-xl:hidden", cell: (r) => <div className="text-[13px] whitespace-nowrap"><When ts={r.updated_at} />{r.author_name && <div className="text-[12px] text-ink-500">by {r.author_name}</div>}</div> },
  ];

  return (
    <>
      <PageHeader
        icon={ListChecks}
        title="Admin access rules"
        subtitle={<ScopeNote />}
        actions={canAuthor && <Link to={scope.to("/jit/rules/new")}><Button variant="primary" icon={Plus}>New rule</Button></Link>}
      />
      <JitNav />
      <DataTable
        columns={columns}
        list={list}
        rowHref={(r) => scope.to(`/jit/rules/${r.id}`)}
        searchPlaceholder="Search rules…"
        toolbar={
          <Select aria-label="Show" className="w-44" value={state} onChange={(e) => setState(e.target.value)}>
            {FILTERS.map((f) => <option key={f.id} value={f.id}>{f.label}</option>)}
          </Select>
        }
        empty={<EmptyState icon={ListChecks} title={list.q ? "No rules match" : "No rules here"}>Without a rule, requests go to a technician for approval. The quickest way to write one is "Create rule from this request" on a request you approved.</EmptyState>}
      />
    </>
  );
}
