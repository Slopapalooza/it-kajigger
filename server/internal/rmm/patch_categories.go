package rmm

// Approval by Windows Update category (a policy's patching.approvals). See docs/api/rmm.md "Patching".
//
// Every Windows update has a category, the classification Windows Update gives it. Security updates are decided per
// severity (security_critical, security_important, ...); every other category has one setting. Updates of no known
// category, and every category or security severity set to "severity" (Follow severity) or not set at all, follow
// the severity settings (critical, important, moderate, low, unspecified), which is how every update was decided
// before categories had settings of their own. Drivers, definitions, and feature packs had settings before; they never
// follow severity. Upgrades without a setting of their own follow feature packs, which covered them before.
//
// Optional updates (offered by Windows Update only on request, such as a preview of next month's cumulative update)
// also follow the "optional" setting: manual holds them for a technician even where their category approves them,
// reject rejects them, and "category" (or no setting) lets their category decide alone.

import (
	"fmt"
	"strings"

	"kajigger/internal/httpx"
)

// patchCategories are the category keys, in the order the policy editor lists them. Each names its setting in
// patching.approvals, except security, which has one setting per severity.
var patchCategories = []string{"security", "critical_updates", "rollups", "updates", "service_packs", "feature_packs", "upgrades", "drivers", "definitions", "tools"}

var patchCategoryLabels = map[string]string{
	"security": "security update", "critical_updates": "critical update", "rollups": "update rollup", "updates": "update",
	"service_packs": "service pack", "feature_packs": "feature pack", "upgrades": "upgrade", "drivers": "driver",
	"definitions": "definition update", "tools": "tool",
}

// patchSeverityOrder lists the patch severity keys, strongest first; "unspecified" is an update Microsoft did not rate.
var patchSeverityOrder = []string{"critical", "important", "moderate", "low", "unspecified"}

// Values a setting in patching.approvals takes.
const (
	followSeverity = "severity" // decide by the update's severity, with the severity settings
	followCategory = "category" // optional: let the update's category decide
)

// approvalChoices lists, for each key of patching.approvals, the values it takes.
var approvalChoices = func() map[string][]string {
	decide := []string{"approve", "manual", "reject"}
	follow := []string{"approve", "manual", "reject", followSeverity}
	out := map[string][]string{"optional": {followCategory, "manual", "reject"}}
	for _, s := range patchSeverityOrder {
		out[s] = decide
		out["security_"+s] = follow
	}
	for _, c := range patchCategories[1:] {
		out[c] = follow
	}
	for _, c := range []string{"feature_packs", "upgrades", "drivers", "definitions"} {
		out[c] = decide // settings that never followed severity
	}
	return out
}()

// validApprovals checks a policy's patching.approvals.
func validApprovals(approvals map[string]string) error {
	for k, v := range approvals {
		choices, ok := approvalChoices[k]
		if !ok {
			return httpx.BadRequest(fmt.Sprintf("patching.approvals has no setting %q", k))
		}
		valid := false
		for _, c := range choices {
			valid = valid || v == c
		}
		if !valid {
			return httpx.BadRequest(fmt.Sprintf("patching.approvals.%s must be %s", k, orList(choices)))
		}
	}
	return nil
}

func orList(items []string) string {
	if len(items) < 2 {
		return strings.Join(items, "")
	}
	return strings.Join(items[:len(items)-1], ", ") + ", or " + items[len(items)-1]
}

// patchCategory maps the category a device reported to a category key, or "" for an update of no known category.
// Agents send short keys (security, critical, definition, rollup, service_pack, feature_pack, upgrade, driver, tool,
// update, other); Windows Update's own names ("Security Updates", "Update Rollups") are accepted too.
func patchCategory(p *missingPatch) string {
	cat := strings.TrimSpace(strings.ReplaceAll(strings.ToLower(p.Category), "_", " "))
	switch {
	case strings.Contains(cat, "driver"):
		return "drivers"
	case strings.Contains(cat, "definition"):
		return "definitions"
	case strings.Contains(cat, "feature pack"):
		return "feature_packs"
	case strings.Contains(cat, "upgrade"):
		return "upgrades"
	case strings.Contains(cat, "security"):
		return "security"
	case strings.Contains(cat, "critical"):
		return "critical_updates"
	case strings.Contains(cat, "rollup"):
		return "rollups"
	case strings.Contains(cat, "service pack"):
		return "service_packs"
	case strings.Contains(cat, "tool"):
		return "tools"
	case cat == "update", cat == "updates":
		return "updates"
	}
	return ""
}

// ratedSeverity is the severity Microsoft gave the update, or "unspecified".
func ratedSeverity(p *missingPatch) string {
	switch p.Severity {
	case "critical", "important", "moderate", "low":
		return p.Severity
	}
	return "unspecified"
}

// severityKey is the severity setting that decides an update following severity. Microsoft leaves the MSRC severity
// blank on many updates (cumulative updates in particular), so an unrated critical update counts as critical and an
// unrated security update as important. A stored update has the same in device_patches.rated_severity (migration 0321),
// which every count reads; change both together.
func severityKey(p *missingPatch) string {
	if s := ratedSeverity(p); s != "unspecified" {
		return s
	}
	switch patchCategory(p) {
	case "critical_updates":
		return "critical"
	case "security":
		return "important"
	}
	return "unspecified"
}

// heldOptional reports whether the policy holds an optional update back from its category: its "optional" setting is
// manual or reject. Severity and category rules leave such an update alone too.
func heldOptional(p *missingPatch, approvals map[string]string) bool {
	if !p.Optional {
		return false
	}
	v := approvals["optional"]
	return v == "manual" || v == "reject"
}

// policyApproval is what a policy's approvals decide for a Windows update (approve, manual, reject, or "" when the
// setting that applies is not set, which waits for a technician), and the setting that decided it. The optional
// setting only holds back: an optional update whose category rejects it stays rejected.
func policyApproval(p *missingPatch, approvals map[string]string) (decision, key string) {
	decision, key = categoryApproval(p, approvals)
	if heldOptional(p, approvals) && decision != "reject" {
		return approvals["optional"], "optional"
	}
	return decision, key
}

// categoryApproval is what the update's category (or severity, where the category follows it) decides.
func categoryApproval(p *missingPatch, approvals map[string]string) (decision, key string) {
	switch cat := patchCategory(p); cat {
	case "":
	case "drivers", "definitions", "feature_packs":
		return approvals[cat], cat
	case "upgrades":
		if v, ok := approvals[cat]; ok {
			return v, cat
		}
		return approvals["feature_packs"], "feature_packs"
	default:
		key = cat
		if cat == "security" {
			key = "security_" + ratedSeverity(p)
		}
		if v := approvals[key]; v != "" && v != followSeverity {
			return v, key
		}
	}
	key = severityKey(p)
	return approvals[key], key
}

// ---------------------------------------------------------------- rules by severity and category

// cleanCategoryMatch checks what a category rule matches: a category key, alone or with a severity
// ("security:important").
func cleanCategoryMatch(match string) (string, error) {
	match = strings.ToLower(strings.TrimSpace(match))
	cat, sev, withSeverity := strings.Cut(match, ":")
	known := false
	for _, c := range patchCategories {
		known = known || c == cat
	}
	if !known {
		return "", httpx.BadRequest("category must be one of " + orList(patchCategories) + ", optionally followed by :severity")
	}
	if !withSeverity {
		return match, nil
	}
	base, andAbove := strings.CutSuffix(sev, "+")
	if !patchSeverities[base] {
		return "", httpx.BadRequest("the severity after the category must be critical, important, moderate, low, or unspecified, optionally followed by + for that severity and above")
	}
	if andAbove && base == "unspecified" {
		return cat, nil // Unspecified and above is every severity: the category alone
	}
	return match, nil
}

// patchSeverityRank orders the severities from unspecified (no rating) up to critical.
var patchSeverityRank = map[string]int{"unspecified": 0, "low": 1, "moderate": 2, "important": 3, "critical": 4}

// ruleSeverityCovers reports whether a rule's severity covers an update. "important+" is Important and above, rated as
// a policy rates it (severityKey: an unrated security update counts as important, an unrated critical update as
// critical). A severity without the + is the form rules were saved in before; it names one severity: `exact`.
func ruleSeverityCovers(want, exact string, p *missingPatch) bool {
	if base, andAbove := strings.CutSuffix(want, "+"); andAbove {
		return patchSeverityRank[severityKey(p)] >= patchSeverityRank[base]
	}
	return want == exact
}

// broadRuleCovers reports whether a severity or category rule approves this Windows update. A severity rule names the
// severity setting the update follows (severityKey) and never covers drivers, definitions, feature packs, or upgrades,
// as before categories had settings; a category rule names the update's category and, optionally, a severity (one
// that Microsoft gave it, "unspecified" for none, or a level and above). An optional update the policy holds back is
// covered only by a rule that includes optional updates.
func broadRuleCovers(r *patchRule, p *missingPatch, approvals map[string]string) bool {
	if p.Kind == "software" || (!r.Optional && heldOptional(p, approvals)) {
		return false
	}
	cat := patchCategory(p)
	switch r.MatchType {
	case "severity":
		switch cat {
		case "drivers", "definitions", "feature_packs", "upgrades":
			return false
		}
		return ruleSeverityCovers(r.Match, severityKey(p), p)
	case "category":
		want, sev, withSeverity := strings.Cut(r.Match, ":")
		return want == cat && (!withSeverity || ruleSeverityCovers(sev, ratedSeverity(p), p))
	}
	return false
}

// severityPhrase names a rule's severity in a sentence: "important", "important or higher", or "" for every severity.
func severityPhrase(sev string) string {
	base, andAbove := strings.CutSuffix(sev, "+")
	switch {
	case !andAbove && base == "unspecified":
		return "unrated"
	case !andAbove, base == "critical":
		return base
	case base == "unspecified":
		return ""
	}
	return base + " or higher"
}

// describeBroadRule names what a severity or category rule covers, for the audit log: "every important security
// update", "every update rollup".
func describeBroadRule(matchType, match string) string {
	if matchType == "severity" {
		if match == "unspecified" {
			return "every unspecified Windows update"
		}
		return strings.Join(strings.Fields("every "+severityPhrase(match)+" Windows update"), " ")
	}
	cat, sev, _ := strings.Cut(match, ":")
	what := nonEmpty(patchCategoryLabels[cat], cat)
	return strings.Join(strings.Fields("every "+severityPhrase(sev)+" "+what), " ")
}
