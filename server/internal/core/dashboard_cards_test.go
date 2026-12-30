package core

import (
	"encoding/json"
	"strings"
	"testing"

	"kajigger/internal/auth"
)

func TestCheckDashboardSetting(t *testing.T) {
	many := `{"all":{"cards":[` + strings.TrimSuffix(strings.Repeat(`{"id":"x","x":0,"w":1},`, 101), ",") + `]}}`
	for body, ok := range map[string]bool{
		`{}`:                         true,
		`{"all":null,"client":null}`: true,
		`{"all":{"cards":[]}}`:       true,
		`{"all":{"cards":[{"id":"alerts","x":0,"w":10,"h":12,"opts":{"rows":5}}]}}`:       true,
		`{"client":{"cards":[{"id":"alerts","x":5,"w":10},{"id":"health","x":0,"w":5}]}}`: true,
		`{"everyone":{"cards":[]}}`: false,
		`{"all":[]}`:                false,
		`{"all":{}}`:                false,
		`{"all":{"cards":[{"id":"alerts","x":0,"w":10,"html":"<b>"}]}}`:               false,
		`{"all":{"cards":[{"id":"<b>","x":0,"w":10}]}}`:                               false,
		`{"all":{"cards":[{"id":"alerts","x":6,"w":10}]}}`:                            false,
		`{"all":{"cards":[{"id":"alerts","x":-1,"w":10}]}}`:                           false,
		`{"all":{"cards":[{"id":"alerts","x":0,"w":0}]}}`:                             false,
		`{"all":{"cards":[{"id":"alerts","x":0,"w":5,"h":0}]}}`:                       false,
		`{"all":{"cards":[{"id":"alerts","x":0,"w":5,"opts":{"rows":"many"}}]}}`:      false,
		`{"all":{"cards":[{"id":"alerts","x":0,"w":5},{"id":"alerts","x":5,"w":5}]}}`: false,
		many: false,
	} {
		var v map[string]any
		if err := json.Unmarshal([]byte(body), &v); err != nil {
			t.Fatal(err)
		}
		if err := checkSetting(dashboardSetting, v); (err == nil) != ok {
			t.Errorf("%.90s: %v", body, err)
		}
	}
}

func TestDashboardCardPermissionsExist(t *testing.T) {
	for name, c := range dashCards {
		if !cardName.MatchString(name) || !auth.KnownPermission(c.perm) {
			t.Errorf("card %q needs the permission %q", name, c.perm)
		}
	}
}
