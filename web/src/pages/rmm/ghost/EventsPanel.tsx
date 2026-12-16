// Events panel: IT-Kajigger's event viewer for the device, read through the Windows event log API.
import { useQuery } from "@tanstack/react-query";
import { FileCode, RefreshCcw, Search } from "lucide-react";
import { useMemo, useState } from "react";
import { Badge, Button, Card, cx, EmptyState, ErrorNote, Field, Input, Loading, Modal, Select, Spinner, Textarea } from "@/components/ui";
import { ApiError } from "@/lib/api";
import { copyText } from "@/lib/clipboard";
import { fmtDateTime } from "@/lib/format";
import { ghostCall, useGhostRead, type Workspace } from "./api";

type Channel = { name: string; kind: "admin" | "operational"; enabled: boolean; classic: boolean };
type EventRow = {
  record_id: number; channel: string; time: string | null; level: number; level_name: string; provider: string; event_id: number;
  task: string; keywords: string; computer: string; user: string | null; message: string;
};
type QueryResult = { events: EventRow[]; more: boolean };

const LEVELS: { n: number; label: string }[] = [
  { n: 1, label: "Critical" }, { n: 2, label: "Error" }, { n: 3, label: "Warning" }, { n: 4, label: "Information" }, { n: 5, label: "Verbose" },
];
const RANGES: { hours: number | null; label: string }[] = [
  { hours: 1, label: "Last hour" }, { hours: 24, label: "Last 24 hours" }, { hours: 168, label: "Last 7 days" }, { hours: 720, label: "Last 30 days" },
  { hours: null, label: "Any time" },
];

function levelTone(level: number) {
  return level === 1 || level === 2 ? "red" : level === 3 ? "yellow" : "gray";
}

export default function EventsPanel({ ws }: { ws: Workspace }) {
  const channels = useGhostRead<{ channels: Channel[] }>(ws.id, "events.channels", undefined, { staleTime: 10 * 60_000 });
  const [channel, setChannel] = useState("System");
  const [channelFilter, setChannelFilter] = useState("");
  const [levels, setLevels] = useState<number[]>([1, 2, 3]);
  const [hours, setHours] = useState<number | null>(24);
  const [ids, setIds] = useState("");
  const [source, setSource] = useState("");
  const [text, setText] = useState("");
  const [customXml, setCustomXml] = useState<string | null>(null);
  const [customOpen, setCustomOpen] = useState(false);
  const [applied, setApplied] = useState(0);
  const [picked, setPicked] = useState<EventRow | null>(null);
  const [pages, setPages] = useState<EventRow[][]>([]);
  const [moreBusy, setMoreBusy] = useState(false);
  const [moreError, setMoreError] = useState<unknown>(null);

  const idList = ids.split(/[\s,]+/).filter(Boolean).map(Number).filter((n) => Number.isInteger(n) && n >= 0 && n <= 65535);
  const params = useMemo(() => {
    if (customXml) return { query_xml: customXml, limit: 100 };
    return {
      channel, levels, since_hours: hours ?? undefined, ids: idList.length ? idList : undefined,
      providers: source.trim() ? [source.trim()] : undefined, text: text.trim() || undefined, limit: 100,
    };
  }, [channel, customXml, applied, levels, hours]); // eslint-disable-line react-hooks/exhaustive-deps

  const query = useQuery({
    queryKey: ["ghost", ws.id, "events.query", params],
    queryFn: async () => {
      const res = await ghostCall<QueryResult>(ws.id, "events.query", params);
      if (res.status !== "ok") throw new ApiError(409, res.error ?? "The device could not read the log", res.status);
      setPages([]);
      return res.result!;
    },
    retry: false,
  });
  const rows = useMemo(() => [...(query.data?.events ?? []), ...pages.flat()], [query.data, pages]);
  const lastPage = pages.length ? pages[pages.length - 1] : query.data?.events;
  const more = pages.length ? (lastPage?.length ?? 0) === 100 : !!query.data?.more;
  const current = picked && rows.some((r) => r.record_id === picked.record_id && r.channel === picked.channel) ? picked : rows[0] ?? null;

  const loadMore = async () => {
    const last = rows[rows.length - 1];
    if (!last || customXml) return;
    setMoreBusy(true);
    setMoreError(null);
    try {
      const res = await ghostCall<QueryResult>(ws.id, "events.query", { ...params, before_record: last.record_id });
      if (res.status !== "ok") throw new ApiError(409, res.error ?? "The device could not read the log", res.status);
      setPages((p) => [...p, res.result!.events]);
    } catch (e) {
      setMoreError(e);
    } finally {
      setMoreBusy(false);
    }
  };

  const list = channels.data?.channels ?? [];
  const classic = list.filter((c) => c.classic);
  const others = list.filter((c) => !c.classic && c.enabled && (!channelFilter || c.name.toLowerCase().includes(channelFilter.toLowerCase())));
  const pick = (name: string) => {
    setCustomXml(null);
    setChannel(name);
    setPicked(null);
  };

  return (
    <div>
      <div className="mb-3.5 flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold">Events</h2>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button icon={FileCode} onClick={() => setCustomOpen(true)}>Load a custom view</Button>
          <Button icon={RefreshCcw} onClick={() => void query.refetch()} loading={query.isFetching}>Refresh</Button>
        </div>
      </div>

      <div className="flex flex-wrap items-start gap-3.5">
        <Card pad={false} className="max-w-[270px] flex-1 basis-56 overflow-hidden">
          <div className="max-h-[640px] overflow-y-auto py-1.5 text-[13px]">
            <ChannelGroup title="Windows Logs" />
            {channels.isLoading && <div className="px-3 py-2"><Spinner /></div>}
            <ErrorNote error={channels.error} className="mx-3" />
            {classic.map((c) => <ChannelItem key={c.name} c={c} active={!customXml && c.name === channel} onClick={() => pick(c.name)} />)}
            <ChannelGroup title="Applications and Services" />
            <div className="px-2.5 pb-1.5">
              <Input value={channelFilter} onChange={(e) => setChannelFilter(e.target.value)} placeholder="Find a log" className="h-8 text-[13px]" />
            </div>
            {others.slice(0, 200).map((c) => <ChannelItem key={c.name} c={c} active={!customXml && c.name === channel} onClick={() => pick(c.name)} />)}
            {others.length > 200 && <p className="px-3 py-1.5 text-xs text-ink-500">{others.length - 200} more; type to narrow the list.</p>}
            {customXml && (
              <>
                <ChannelGroup title="Custom view" />
                <ChannelItem c={{ name: "Loaded view", kind: "admin", enabled: true, classic: false }} active onClick={() => setCustomOpen(true)} />
              </>
            )}
          </div>
        </Card>

        <div className="flex min-w-0 flex-[999_1_520px] flex-col gap-3.5">
          <Card pad={false} className="overflow-hidden">
            <form
              className="flex flex-wrap items-center gap-2 border-b border-ink-100 px-3 py-2.5"
              onSubmit={(e) => {
                e.preventDefault();
                setApplied((n) => n + 1);
              }}
            >
              {customXml ? (
                <span className="text-[13px] text-ink-600">Showing the loaded custom view. <button type="button" className="font-medium text-brand-700 hover:underline" onClick={() => setCustomXml(null)}>Back to {channel}</button></span>
              ) : (
                <>
                  {LEVELS.map((l) => (
                    <button
                      key={l.n}
                      type="button"
                      aria-pressed={levels.includes(l.n)}
                      onClick={() => setLevels((v) => (v.includes(l.n) ? v.filter((x) => x !== l.n) : [...v, l.n]))}
                      className={cx("h-7 rounded-full border px-2.5 text-[12.5px]", levels.includes(l.n) ? "border-brand-600 bg-brand-50 text-brand-800" : "border-ink-200 bg-white text-ink-700")}
                    >
                      {l.label}
                    </button>
                  ))}
                  <Select className="h-8 w-auto text-[13px]" value={hours ?? ""} onChange={(e) => setHours(e.target.value ? Number(e.target.value) : null)} aria-label="Time range">
                    {RANGES.map((r) => <option key={r.label} value={r.hours ?? ""}>{r.label}</option>)}
                  </Select>
                  <Input className="h-8 w-36 text-[13px]" value={ids} onChange={(e) => setIds(e.target.value)} placeholder="Event IDs" aria-label="Event IDs" />
                  <Input className="h-8 w-44 text-[13px]" value={source} onChange={(e) => setSource(e.target.value)} placeholder="Source" aria-label="Source" />
                  <Input className="h-8 w-44 text-[13px]" value={text} onChange={(e) => setText(e.target.value)} placeholder="Words in the message" aria-label="Words in the message" />
                  <Button size="sm" type="submit" icon={Search}>Apply</Button>
                </>
              )}
              <span className="ml-auto text-[12.5px] text-ink-500">{query.isFetching ? "Reading…" : `${rows.length}${more ? "+" : ""} events · newest first`}</span>
            </form>
            {query.isLoading ? (
              <Loading label="Reading the log on the device" />
            ) : query.error ? (
              <ErrorNote error={query.error} className="m-3" />
            ) : rows.length === 0 ? (
              <EmptyState title="No events match">Try more levels, a longer time range, or another log.</EmptyState>
            ) : (
              <div className="max-h-[420px] overflow-y-auto">
                <table className="w-full text-[13px]">
                  <thead className="sticky top-0 bg-ink-50 text-left text-xs font-semibold whitespace-nowrap text-ink-600">
                    <tr><th className="px-3 py-2">Level</th><th className="px-3 py-2">Date and time</th><th className="px-3 py-2">Source</th><th className="px-3 py-2">Event ID</th><th className="hidden px-3 py-2 2xl:table-cell">Task category</th></tr>
                  </thead>
                  <tbody>
                    {rows.map((e) => {
                      const on = current?.record_id === e.record_id && current?.channel === e.channel;
                      return (
                        <tr key={`${e.channel}:${e.record_id}`} className={cx("cursor-pointer border-t border-ink-100", on ? "bg-brand-50" : "hover:bg-ink-50")} onClick={() => setPicked(e)}>
                          <td className="px-3 py-1.5"><button type="button" className="text-left" onClick={() => setPicked(e)}><Badge tone={levelTone(e.level)}>{e.level_name}</Badge></button></td>
                          <td className="px-3 py-1.5 whitespace-nowrap tabular-nums text-ink-700">{fmtDateTime(e.time)}</td>
                          <td className="max-w-64 truncate px-3 py-1.5">{e.provider}</td>
                          <td className="px-3 py-1.5 font-mono text-[12.5px]">{e.event_id}</td>
                          <td className="hidden px-3 py-1.5 text-ink-500 2xl:table-cell">{e.task}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
                {more && !customXml && !text.trim() && (
                  <div className="border-t border-ink-100 p-2 text-center">
                    <Button size="sm" loading={moreBusy} onClick={() => void loadMore()}>Load older events</Button>
                    <ErrorNote error={moreError} className="mt-2" />
                  </div>
                )}
                {more && (customXml || text.trim()) && <p className="border-t border-ink-100 p-2 text-center text-xs text-ink-500">More events match. Narrow the filters to see them.</p>}
              </div>
            )}
          </Card>
          {current && <EventDetail ws={ws} event={current} />}
        </div>
      </div>
      <CustomViewDialog open={customOpen} initial={customXml ?? ""} onClose={() => setCustomOpen(false)} onLoad={(xml) => { setCustomXml(xml); setPicked(null); setCustomOpen(false); }} />
    </div>
  );
}

function ChannelGroup({ title }: { title: string }) {
  return <div className="px-3 pt-2.5 pb-1 text-[11px] font-semibold tracking-[0.06em] text-ink-600 uppercase">{title}</div>;
}

function ChannelItem({ c, active, onClick }: { c: Channel; active: boolean; onClick: () => void }) {
  const short = c.classic ? c.name : c.name.replace(/^Microsoft-Windows-/, "").replace(/\//g, " › ");
  return (
    <button
      type="button"
      title={c.name}
      onClick={onClick}
      className={cx("flex w-full items-center gap-2 px-3 py-1.5 text-left", active ? "bg-brand-50 font-semibold text-brand-800" : "text-ink-800 hover:bg-ink-50")}
    >
      <span className="min-w-0 flex-1 truncate">{short}</span>
      {!c.enabled && <span className="text-[11px] text-ink-500">off</span>}
    </button>
  );
}

function EventDetail({ ws, event }: { ws: Workspace; event: EventRow }) {
  const [tab, setTab] = useState<"general" | "xml">("general");
  const detail = useGhostRead<{ xml: string | null; message: string }>(ws.id, "events.detail", { channel: event.channel, record_id: event.record_id }, { enabled: tab === "xml" });
  const fields: [string, string][] = [
    ["Log name", event.channel], ["Source", event.provider], ["Event ID", String(event.event_id)], ["Level", event.level_name],
    ["Logged", fmtDateTime(event.time)], ["Task category", event.task], ["User", event.user ?? "N/A"], ["Computer", event.computer],
    ["Keywords", event.keywords || "None"],
  ];
  return (
    <Card pad={false}>
      <div className="flex gap-1 px-2 shadow-[inset_0_-1px_0_var(--color-ink-100)]">
        {(["general", "xml"] as const).map((t) => (
          <button key={t} type="button" onClick={() => setTab(t)} className={cx("border-b-2 px-3 py-2 text-[13px] font-medium", tab === t ? "border-brand-600 text-brand-700" : "border-transparent text-ink-500 hover:text-ink-800")}>
            {t === "general" ? "General" : "Details (XML)"}
          </button>
        ))}
      </div>
      {tab === "general" ? (
        <div className="p-4">
          <p className="text-[13.5px] whitespace-pre-wrap text-ink-900">{event.message}</p>
          <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-2 text-[12.5px] md:grid-cols-3">
            {fields.map(([k, v]) => (
              <div key={k}><dt className="text-[11.5px] text-ink-500">{k}</dt><dd className="break-words text-ink-900">{v}</dd></div>
            ))}
          </dl>
          <div className="mt-3.5 flex flex-wrap gap-2">
            <Button size="sm" onClick={() => void copyText(`${fields.map(([k, v]) => `${k}: ${v}`).join("\n")}\n\n${event.message}`)}>Copy as text</Button>
          </div>
        </div>
      ) : detail.isLoading ? (
        <Loading label="Reading the event" />
      ) : detail.error ? (
        <ErrorNote error={detail.error} className="m-3" />
      ) : (
        <pre className="term m-3 max-h-80">{detail.data?.xml ?? "Windows returned no XML for this event."}</pre>
      )}
    </Card>
  );
}

function CustomViewDialog({ open, initial, onClose, onLoad }: { open: boolean; initial: string; onClose: () => void; onLoad: (xml: string) => void }) {
  const [xml, setXml] = useState(initial);
  const ok = xml.includes("<QueryList") && xml.includes("</QueryList>");
  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Load a custom view"
      description="Paste a custom view exported from Event Viewer (an .xml file), or the XML from a filter's XML tab. Windows runs the query on the device as it is."
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" disabled={!ok} onClick={() => onLoad(xml)}>Show events</Button></>}
    >
      <Field label="View XML" hint={ok || !xml ? "Up to 64 KiB. Only the <QueryList> part is used." : "This text has no <QueryList> element."}>
        <Textarea rows={12} className="font-mono text-xs" value={xml} onChange={(e) => setXml(e.target.value)} placeholder={'<QueryList>\n  <Query Id="0" Path="System">\n    <Select Path="System">*[System[(Level=1 or Level=2)]]</Select>\n  </Query>\n</QueryList>'} />
      </Field>
    </Modal>
  );
}
