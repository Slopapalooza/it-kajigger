package jit

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"kajigger/internal/jit/wire"
)

// The native route's evidence rules after the gate review's rerun ruling (docs/jit-admin.md D28, delegation items 65
// and 66), kept here in one place so they are easy to adjust: the classes a native request may carry, the class
// reasons native_displayed: deny lets through, what location_from_requester needs that the server can see, and the
// acknowledgments an approval needs. Intake, evaluation, the join and attach paths, and decide all read these.

// nativeClasses are the evidence classes a native request may carry. identified is not one: the prompt's location
// line is the command line the requesting program supplied, so nothing on a Windows prompt proves which file Windows
// starts (rerun R2). A native request that carries anything else is invalid.
var nativeClasses = []wire.EvidenceClass{wire.EvidenceDisplayed, wire.EvidenceUnidentified}

// nativeDisplayedDenyPasses are the class reasons with which a displayed prompt still reaches a technician while the
// tenant's native_displayed is deny: hygiene that makes sure the blocklist and the scan ran on the named file, not a
// stop for a program that names one file and starts another.
var nativeDisplayedDenyPasses = []wire.ClassReason{wire.ClassLocationFromRequester}

// nativeClassValid checks a native request's class at intake: "" when it is valid, otherwise the field that is not.
// class_reason is never null on the native route.
func nativeClassValid(n *wire.NativeRequest) string {
	switch {
	case !slices.Contains(nativeClasses, n.EvidenceClass):
		return "native.evidence_class"
	case n.ClassReason == nil:
		return "native.class_reason"
	}
	return ""
}

// nativeAttemptClassValid says whether a native attempt's class is one a native request may carry.
func nativeAttemptClassValid(c wire.EvidenceClass) bool {
	return slices.Contains(nativeClasses, c)
}

// nativeDisplayedAllowed says whether the tenant's native_displayed setting lets this displayed prompt reach a
// technician: always under technician (and an unknown value reads as deny), and under deny only for the reasons in
// nativeDisplayedDenyPasses.
func nativeDisplayedAllowed(n *wire.NativeRequest, setting wire.NativeDisplayed) bool {
	return setting == wire.NativeDisplayedTechnician || (n.ClassReason != nil && slices.Contains(nativeDisplayedDenyPasses, *n.ClassReason))
}

// nativeClassChecked holds a native prompt's class and class reason to what the server can see, before joining,
// evaluation, storage, and the approval rules read them: first nativeDetailsChecked, then nativeReasonChecked. It
// returns why the report changed, or "" when it stands.
func nativeClassChecked(n *wire.NativeRequest, e *Evidence) string {
	if why := nativeDetailsChecked(n); why != "" {
		return why
	}
	return nativeReasonChecked(n, e)
}

// nativeDetailsChecked makes a native prompt whose details were not read unidentified, with the class reason
// details_not_read (docs/jit-admin.md delegation item 107, from Fable's assessment ND-H1). It decides from the fields
// the server has, not only from the broker's reason, so a broker from before item 107 cannot send such a prompt as
// displayed:
//   - item 107's inference: no location (observation.path null or blank), no class ID, and details_opened false,
//     whatever class of the native route and class reason the broker names. Item 107 also names no evidence; evidence
//     needs a location (the broker examines only the path it read), so the server does not wait for its absence;
//   - a displayed prompt from which no location was read, whatever details_opened says: the opening may have
//     worked and the reading after it failed;
//   - a displayed prompt whose class reason is details_not_read, which goes with unidentified only.
//
// Without the location the server knows nothing past the prompt's name and publisher: not its kind (it may be a COM
// elevation or an installer), not its command line, and no file the blocklist and the scan checked or the first
// process could be compared with. It leaves alone an unidentified prompt with layout_unknown, which comes before
// details_not_read (its name and publisher come from a layout the observer does not know, so they must never be shown
// as read); a COM prompt, whose kind refuses it; and a class the native route does not use or a prompt without a
// class reason, which nativeClassValid and the evaluation refuse. It returns why, or "" when the class stands.
func nativeDetailsChecked(n *wire.NativeRequest) string {
	if !slices.Contains(nativeClasses, n.EvidenceClass) || n.ClassReason == nil || n.Observation.Kind == wire.PromptComClass {
		return ""
	}
	class, reported, o := n.EvidenceClass, *n.ClassReason, &n.Observation
	if class == wire.EvidenceUnidentified && (reported == wire.ClassDetailsNotRead || reported == wire.ClassLayoutUnknown) {
		return ""
	}
	blank := func(s *string) bool { return s == nil || strings.TrimSpace(*s) == "" }
	why := ""
	switch {
	case blank(o.Path) && blank(o.CLSID) && !o.DetailsOpened:
		why = "no location and no class ID were read, and the details were not opened"
	case class == wire.EvidenceDisplayed && blank(o.Path):
		why = "no location was read from the prompt"
	case class == wire.EvidenceDisplayed && reported == wire.ClassDetailsNotRead:
		why = "the broker says the prompt's details were not read"
	default:
		return ""
	}
	reason := wire.ClassDetailsNotRead
	n.EvidenceClass, n.ClassReason = wire.EvidenceUnidentified, &reason
	return fmt.Sprintf("reported %s (%s), evaluated as unidentified (%s): %s", clip(string(class), 32), clip(string(reported), 32),
		reason, why)
}

// nativeReasonChecked holds the broker's location_from_requester to what the server can see of section 11.3: a
// program prompt; the file's evidence; a location the requester cannot write without the trusted-owner allowance; a
// complete command line no longer than maxNativeArgs; and a publisher Windows showed that agrees with the signature
// (a verified publisher with a trusted signature, or none with an unsigned, invalid, or untrusted-root one). A
// publisher marker that was not read (publisher_verified null) is not checked and never gives publisher_inconsistent
// on its own; only a signature the broker could not judge does (delegation item 88). When a step fails, the request's
// class_reason becomes that step's reason, so every later check (native_displayed: deny, the acknowledgments,
// joining) uses the stricter one; it returns why, or "" when the reason stands. Other reasons are already at most
// what location_from_requester allows, and are kept as sent.
func nativeReasonChecked(n *wire.NativeRequest, e *Evidence) string {
	if n.ClassReason == nil || *n.ClassReason != wire.ClassLocationFromRequester {
		return ""
	}
	why, reason := "", wire.ClassReason("")
	args := n.Observation.Arguments
	marker := n.Observation.PublisherVerified
	judged := e != nil && slices.Contains([]string{"trusted", "unsigned", "invalid", "untrusted_root"}, e.Signature.State)
	switch {
	case n.Observation.Kind != wire.PromptProgram:
		why, reason = "the prompt is not a program prompt", wire.ClassNotAProgram
	case e == nil || e.SHA256 == "":
		why, reason = "the request carries no file evidence", wire.ClassFileUnreadable
	case !e.Location.Protected || e.Location.Staged || e.Location.OwnerAllowance == nil || *e.Location.OwnerAllowance:
		why, reason = "the file is not in a place the user cannot write (without the trusted-owner allowance)", wire.ClassLocationUserWritable
	case args != nil && (args.Redacted > 0 || args.Truncated || args.Display != args.Exact):
		why, reason = "the command line was cut, redacted, or changed by cleaning", wire.ClassCommandLineIncomplete
	case args != nil && utf8.RuneCountInString(args.Exact) > maxNativeArgs:
		why, reason = fmt.Sprintf("the command line is longer than %d characters", maxNativeArgs), wire.ClassCommandLineIncomplete
	case marker != nil && *marker && e.Signature.State != "trusted":
		why, reason = "Windows showed a verified publisher, but the file's signature is not trusted", wire.ClassPublisherInconsistent
	case marker != nil && !*marker && (!judged || e.Signature.State == "trusted"):
		why, reason = "Windows showed no verified publisher, but the file's signature is "+nonEmpty(clip(e.Signature.State, 32), "not reported"),
			wire.ClassPublisherInconsistent
	case marker == nil && !judged:
		why, reason = "the prompt's verified-publisher marker was not read, and the file's signature could not be judged ("+
			nonEmpty(clip(e.Signature.State, 32), "not reported")+")", wire.ClassPublisherInconsistent
	}
	if why == "" {
		return ""
	}
	n.ClassReason = &reason
	return fmt.Sprintf("reported location_from_requester, evaluated as %s: %s", reason, why)
}

// nativeAck is an acknowledgment a native approval needs (section 8): the decide body's field and the sentence the
// technician acknowledged, which the decision's internal note and the audit line keep.
type nativeAck struct {
	Field    string
	Sentence string
}

// unidentifiedReuse is what an unidentified approval lets through (contract sections 8 and 11.6): nothing that names
// the program is in its digest, so any other prompt on the device, for the same user and sign-in, that is unreadable in
// the same way can use the approval until redeem_until. The approver is told before approving (the evaluation's
// notices) and acknowledges it (ackUnidentified). For details_not_read the name and publisher are in the digest
// (delegation item 107), so the approval is narrower: detailsNotReadReuse.
const unidentifiedReuse = "Any other Windows prompt on this device that Admin Access cannot read either, for this user in the same " +
	"sign-in, can use this approval until it expires: nothing was read from this prompt to tell them apart."

const detailsNotReadReuse = "Any other Windows prompt on this device that shows this name and publisher, and whose details Admin " +
	"Access does not read either, for this user in the same sign-in, can use this approval until it expires."

// nativeUnknowns is what is unknown about every unidentified prompt, whatever its class reason (delegation item 107,
// Fable's assessment ND-H1 and ND-M2): its kind (the refusal of COM elevation works only on a kind that was read), the
// file and its command line, the checks that did not run, and the first-process comparison that cannot happen.
const nativeUnknowns = "Admin Access does not know what kind of prompt this is (it may elevate a COM object or run an installer), " +
	"which file Windows will start, or its command line. No blocklist or scan ran, and the program Windows starts cannot be " +
	"compared with anything read from this prompt."

// unidentifiedReuseFor is the reuse sentence for an unidentified prompt's class reason.
func unidentifiedReuseFor(n *wire.NativeRequest) string {
	if n.ClassReason != nil && *n.ClassReason == wire.ClassDetailsNotRead {
		return detailsNotReadReuse
	}
	return unidentifiedReuse
}

var (
	// ackUnidentified: one acknowledgment for every unidentified prompt (section 8, delegation item 107): that nothing
	// identifies the program, what the approval lets through, and what is unknown. ackDetailsNotRead is the same
	// acknowledgment with the sentences for details_not_read.
	ackUnidentified = nativeAck{"acknowledge_unidentified",
		"Nothing usable was read from the prompt, so nothing identifies the program. " + unidentifiedReuse + " " + nativeUnknowns}
	ackDetailsNotRead = nativeAck{ackUnidentified.Field,
		"Admin Access could not open or read this prompt's details, so nothing identifies the program. " + detailsNotReadReuse + " " +
			nativeUnknowns}
	ackNoVerifiedPublisher = nativeAck{"acknowledge_no_verified_publisher",
		"Windows shows no verified publisher, so the name is only a file name. Nothing on this prompt proves which file Windows will start."}
	// The same acknowledgment for a publisher marker that was not read (publisher_verified null), with its own sentence
	// (section 8, delegation item 88).
	ackPublisherNotChecked = nativeAck{ackNoVerifiedPublisher.Field,
		"Admin Access could not read whether Windows showed a verified publisher, so the name is only a file name. Nothing on this prompt proves which file Windows will start."}
	ackPublisherInconsistent = nativeAck{"acknowledge_publisher_inconsistent",
		"The location on this prompt does not name the program Windows will start."}
)

// nativeAcks are the acknowledgments approving this prompt needs, in a fixed order: an unidentified prompt, whatever
// its class reason (one acknowledgment, with the sentences for its class reason); a displayed prompt for which Windows
// shows no verified publisher; and the class reason publisher_inconsistent. Every other native approval needs no
// extra step.
func nativeAcks(n *wire.NativeRequest) []nativeAck {
	var out []nativeAck
	switch n.EvidenceClass {
	case wire.EvidenceUnidentified:
		if n.ClassReason != nil && *n.ClassReason == wire.ClassDetailsNotRead {
			out = append(out, ackDetailsNotRead)
		} else {
			out = append(out, ackUnidentified)
		}
	case wire.EvidenceDisplayed:
		switch v := n.Observation.PublisherVerified; {
		case v == nil:
			out = append(out, ackPublisherNotChecked)
		case !*v:
			out = append(out, ackNoVerifiedPublisher)
		}
	}
	if n.ClassReason != nil && *n.ClassReason == wire.ClassPublisherInconsistent {
		out = append(out, ackPublisherInconsistent)
	}
	return out
}

// nativeAckNames are the decide body's fields of acks, for the event trail.
func nativeAckNames(acks []nativeAck) []string {
	out := []string{}
	for _, a := range acks {
		out = append(out, a.Field)
	}
	return out
}

// nativeJoinKey is what a native prompt must share with a waiting request or a redeemable approval to join or attach
// to it, besides the fingerprint: the class, the class reason, and whether Windows showed a verified publisher (true,
// false, or null when the marker was not read: each has its own acknowledgment sentence). A prompt that needs an
// acknowledgment the approval was not given for never rides on it.
func nativeJoinKey(n *wire.NativeRequest) string {
	if n == nil {
		return ""
	}
	reason := ""
	if n.ClassReason != nil {
		reason = string(*n.ClassReason)
	}
	verified := "null"
	if v := n.Observation.PublisherVerified; v != nil {
		verified = strconv.FormatBool(*v)
	}
	return fmt.Sprintf("%s/%s/%s", n.EvidenceClass, reason, verified)
}

// nativeJoinKeySQL is nativeJoinKey computed from a stored native column (col is a trusted column name, never input).
func nativeJoinKeySQL(col string) string {
	return `(coalesce(` + col + `->>'evidence_class', '') || '/' || coalesce(` + col + `->>'class_reason', '') || '/' ||
		coalesce(` + col + `->'observation'->>'publisher_verified', 'null'))`
}
