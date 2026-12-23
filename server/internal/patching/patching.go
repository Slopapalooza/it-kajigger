// Package patching says in one place when a device lacks a Windows update that matters, and when that is not known.
// Every report and page that counts patched devices uses these expressions, so they cannot disagree.
package patching

// KnownDays is how many days a device's last full search for Windows updates counts. After that nobody knows what it
// lacks: "nothing is missing" is then not known, never a yes.
const KnownDays = 30

// MissingSQL is a condition on a device_patches row (patch is its alias): the device lacks this critical or important
// Windows update. rated_severity counts an unrated security update as important and an unrated critical update as
// critical, as approvals and alerts do. An update a technician or a rule rejected does not count.
func MissingSQL(patch string) string {
	return "(" + patch + ".status in ('pending', 'approved', 'failed') and " + patch + ".rated_severity in ('critical', 'important'))"
}

// BlockedSQL is a condition on a device_patches row (patch is its alias): the device lacks this critical or important
// Windows update, and a technician or a rule rejected it. MissingSQL leaves these out, so a page that says nothing is
// missing says how many there are.
func BlockedSQL(patch string) string {
	return "(" + patch + ".status = 'rejected' and " + patch + ".rated_severity in ('critical', 'important'))"
}

// LastSearchSQL is when a device (device is the alias of a devices row) last asked Windows Update what it lacks; null
// when it never did. A search that Windows Update did not answer leaves the time as it was.
func LastSearchSQL(device string) string {
	at := device + ".patch_summary ->> 'last_scan_at'"
	return "(case when " + at + ` ~ '^\d{4}-\d{2}-\d{2}T' then (` + at + ")::timestamptz end)"
}
