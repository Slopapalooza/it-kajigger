package wire

import (
	"encoding/json"
	"fmt"
)

// A value that carries authority is refused when it is unknown (enums.go). A field that is left out never reaches
// its type's reader, so the messages below check theirs once they are read: a state nobody sent is refused like one
// nobody knows. The broker writes every one of these fields.

// requireFields refuses a message in which one of the named values is empty. fields is name, value, name, value.
func requireFields(fields ...string) error {
	for i := 0; i+1 < len(fields); i += 2 {
		if fields[i+1] == "" {
			return fmt.Errorf("%s is missing", fields[i])
		}
	}
	return nil
}

func (v *AttemptUpdate) UnmarshalJSON(b []byte) error {
	type plain AttemptUpdate
	if err := json.Unmarshal(b, (*plain)(v)); err != nil {
		return err
	}
	return requireFields("state", string(v.State))
}

func (v *GrantState) UnmarshalJSON(b []byte) error {
	type plain GrantState
	if err := json.Unmarshal(b, (*plain)(v)); err != nil {
		return err
	}
	return requireFields("state", string(v.State))
}

func (v *NativeAttempt) UnmarshalJSON(b []byte) error {
	type plain NativeAttempt
	if err := json.Unmarshal(b, (*plain)(v)); err != nil {
		return err
	}
	if v.Preview == "" {
		v.Preview = TileUnavailable // display only: left out reads as unknown does
	}
	return requireFields("state", string(v.State), "evidence_class", string(v.EvidenceClass),
		"observation.kind", string(v.Observation.Kind))
}

// UnmarshalJSON reads a full lease report. The no_record short form has none of these fields and is read apart.
func (v *Lease) UnmarshalJSON(b []byte) error {
	type plain Lease
	if err := json.Unmarshal(b, (*plain)(v)); err != nil {
		return err
	}
	if err := requireFields("route", string(v.Route), "kind", string(v.Kind), "state", string(v.State),
		"disposal.state", string(v.Disposal.State)); err != nil {
		return err
	}
	if v.Exchange != nil {
		if err := requireFields("exchange.state", string(v.Exchange.State)); err != nil {
			return err
		}
	}
	if v.Workload != nil {
		return requireFields("workload.state", string(v.Workload.State))
	}
	return nil
}
