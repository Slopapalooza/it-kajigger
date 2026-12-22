package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

// A simulated device connects with the key it kept, and enrolls again with that key as proof once the server refuses it.
func TestSimulatedDevicesKeepTheirKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "keys.json")
	enrolled := make(chan map[string]any, 4)
	used := make(chan string, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/agent/v1/enroll" {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			enrolled <- body
			_ = json.NewEncoder(w).Encode(map[string]any{"device_id": 7, "device_key": "kjd_7_second"})
			return
		}
		used <- r.Header.Get("Authorization")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	keys, err := openKeys(path, false)
	if err != nil {
		t.Fatal(err)
	}
	a := &agent{server: srv.URL, p: profile{name: "T-1"}, keys: keys}
	if err := keys.put(a.keyName(), savedKey{DeviceID: 7, Key: "kjd_7_first"}); err != nil {
		t.Fatal(err)
	}
	if a.keys, err = openKeys(path, false); err != nil || a.keys.get(a.keyName()).Key != "kjd_7_first" {
		t.Fatalf("a second run does not have the key: %v", err)
	}
	if forgotten, err := openKeys(path, true); err != nil || forgotten.get(a.keyName()).Key != "" {
		t.Fatalf("-forget-keys kept a key: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	go a.run(ctx, map[string]any{"deploy_id": "x"}, time.Second)
	if got := <-used; got != "Bearer kjd_7_first" {
		t.Fatalf("first connection used %q", got)
	}
	if body := <-enrolled; body["previous_key"] != "kjd_7_first" {
		t.Fatalf("enrolled again without the proof: %v", body["previous_key"])
	}
	if got := <-used; got != "Bearer kjd_7_second" {
		t.Fatalf("second connection used %q", got)
	}
}
