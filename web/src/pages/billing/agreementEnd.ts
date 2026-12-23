// The end date of an agreement in the editor. The editor shows the date that will be saved, so the person who ends an
// agreement can choose another one first. Dates are YYYY-MM-DD, "" for none. The server follows the same rules when a
// request gives no date (saveAgreement in server/internal/billing/agreements.go).

type Status = "draft" | "active" | "ended";
/** The agreement as it is saved; null for a new one. */
type Saved = { status: Status; ends_on: string } | null;
type Shown = { status: Status; starts_on: string; ends_on: string };

/** A draft, or an agreement that has not started: ended now, it never ran and gets no end date. */
export function neverRan(saved: Saved, form: Pick<Shown, "status" | "starts_on">, today: string): boolean {
  return form.status === "ended" && (saved?.status === "draft" || (saved?.status === "active" && form.starts_on > today));
}

/** The end date to show after the status was changed to `status`. */
export function endDateFor(status: Status, saved: Saved, form: Shown, today: string): string {
  if (status === form.status || !saved) return form.ends_on;
  if (status === "ended") {
    if (saved.status === "ended") return saved.ends_on;
    if (neverRan(saved, { status, starts_on: form.starts_on }, today)) return "";
    return form.ends_on && form.ends_on <= today ? form.ends_on : today;
  }
  if (form.status !== "ended") return form.ends_on;
  // Not ended after all: the date as it was saved. One made active again goes on without an end that has come.
  return saved.status === "ended" && status === "active" && saved.ends_on <= today ? "" : saved.ends_on;
}

/** What the end date of an ended agreement means, for the line under the field. `warn`: labor is still covered. */
export function endNote(saved: Saved, form: Shown & { covers_time: boolean }, today: string): { text: string; warn: boolean } | null {
  if (form.status !== "ended") return null;
  if (neverRan(saved, form, today)) return { text: "It never ran, so it has no end date and covers no labor.", warn: false };
  if (!form.ends_on) {
    if (saved?.status === "active") return { text: "Without a date, it ends today.", warn: false };
    if (saved?.ends_on) return { text: "Without a new date, the saved one stays.", warn: false };
    return form.covers_time ? { text: "Without a date, it covers no labor.", warn: false } : null;
  }
  if (!form.covers_time) return { text: "No more invoices are made.", warn: false };
  if (form.ends_on > today) return { text: "No more invoices are made, but labor stays covered through this day. Choose today to stop covering it now.", warn: true };
  return { text: "Labor through this day stays covered. Later labor is billed by the hour.", warn: false };
}
