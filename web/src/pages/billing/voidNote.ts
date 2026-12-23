// What the question before voiding an invoice says about the time on it.

type Line = { kind: string };
type Schedule = { auto_bill: string; auto_bill_time: boolean };

/** The sentence about time, or null when the invoice has none. `client` is the client's automatic billing; undefined when it
 * could not be loaded. */
export function voidNote(items: Line[], client: Schedule | undefined): string | null {
  if (!items.some((i) => i.kind === "time")) return null;
  const back = "The time on it becomes unbilled again.";
  if (!client || client.auto_bill === "off" || !client.auto_bill_time) return back;
  return `${back} Automatic billing puts it on another invoice, unless you set it to not billable before the next billing date.`;
}
