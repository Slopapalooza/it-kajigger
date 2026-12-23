// The end date of an agreement in the editor. The editor shows the date that will be saved, so the person who ends an
// agreement can choose another one first. Dates are YYYY-MM-DD, "" for none. The server follows the same rules when a
// request gives no date (saveAgreement in server/internal/billing/agreements.go).

type Status = "draft" | "active" | "ended";
/** The agreement as it is saved; null for a new one. invoiced_through is the last day that its invoices cover. */
type Saved = { status: Status; ends_on: string; invoiced_through: string } | null;
type Shown = { status: Status; starts_on: string; ends_on: string };

/** A draft, or an agreement that has not started: ended now, it never ran and gets no end date. */
export function neverRan(saved: Saved, form: Pick<Shown, "status" | "starts_on">, today: string): boolean {
  return form.status === "ended" && (saved?.status === "draft" || (saved?.status === "active" && form.starts_on > today));
}

/** The last day that an invoice covers, or today if that is later. Ending on that day bills nothing twice. */
const paidDay = (saved: Saved, today: string) => (saved && saved.invoiced_through > today ? saved.invoiced_through : today);

/** The end date to show after the status was changed to `status`. */
export function endDateFor(status: Status, saved: Saved, form: Shown, today: string): string {
  if (status === form.status || !saved) return form.ends_on;
  if (status === "ended") {
    if (saved.status === "ended") return saved.ends_on;
    if (neverRan(saved, { status, starts_on: form.starts_on }, today)) return "";
    const day = paidDay(saved, today);
    return form.ends_on && form.ends_on <= day ? form.ends_on : day;
  }
  if (form.status !== "ended") return form.ends_on;
  // Not ended after all: the date as it was saved. One made active again goes on without an end that has come, or that
  // leaves no period to invoice.
  return saved.status === "ended" && status === "active" && saved.ends_on <= paidDay(saved, today) ? "" : saved.ends_on;
}

/** What the end date of an ended agreement means, for the line under the field. `warn`: it is worth a second look, because
 * paid days are not covered, or days that nobody pays are. `fmt` writes a date for people. */
export function endNote(saved: Saved, form: Shown & { covers_time: boolean }, today: string, fmt: (date: string) => string): { text: string; warn: boolean } | null {
  if (form.status !== "ended") return null;
  if (neverRan(saved, form, today)) return { text: "It never ran, so it has no end date and covers no labor.", warn: false };
  if (!form.ends_on) {
    if (saved?.status === "active") return { text: `Without a date, it ends ${endsWithout(saved, today, fmt)}.`, warn: false };
    if (saved?.ends_on) return { text: "Without a new date, the saved one stays.", warn: false };
    return form.covers_time ? { text: "Without a date, it covers no labor.", warn: false } : null;
  }
  const invoiced = saved?.invoiced_through ?? "";
  if (form.ends_on < invoiced) {
    const paid = `The last invoice covers the days through ${fmt(invoiced)}, and no credit is made.`;
    if (!form.covers_time) return { text: `No more invoices are made. ${paid}`, warn: false };
    return { text: `${paid} Labor after ${fmt(form.ends_on)} is billed by the hour, although the flat fee covers those days. Choose ${fmt(invoiced)} to keep it covered until then.`, warn: true };
  }
  if (!form.covers_time) return { text: "No more invoices are made.", warn: false };
  const day = paidDay(saved, today);
  if (form.ends_on > day) {
    return { text: `No more invoices are made, but labor stays covered through this day. Choose ${day === today ? "today" : fmt(day)} to cover it only ${day === today ? "until now" : "for the days that are invoiced"}.`, warn: true };
  }
  return { text: "Labor through this day stays covered. Later labor is billed by the hour.", warn: false };
}

/** The day that the server chooses when no date is given: a saved end that comes first stays. */
function endsWithout(saved: NonNullable<Saved>, today: string, fmt: (date: string) => string): string {
  const day = saved.ends_on && saved.ends_on < paidDay(saved, today) ? saved.ends_on : paidDay(saved, today);
  return day === today ? "today" : `on ${fmt(day)}`;
}
