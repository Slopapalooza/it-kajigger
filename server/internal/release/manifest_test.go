package release

import (
	"encoding/json"
	"strings"
	"testing"
)

func testManifest() Manifest {
	return Manifest{Version: "1.4.0", Image: "ghcr.io/slopapalooza/it-kajigger", Digest: "sha256:" + strings.Repeat("a", 64),
		UpdaterImage: "ghcr.io/slopapalooza/it-kajigger-updater", UpdaterDigest: "sha256:" + strings.Repeat("b", 64),
		AgentBuilds: []AgentBuild{{Component: "agent", Version: "0.1.19", OS: "windows", Arch: "x86_64",
			Asset: "itkj-agent-0.1.19-windows-x86_64.exe", SHA256: strings.Repeat("c", 64), Size: 1234}}}
}

func TestSignAndVerify(t *testing.T) {
	pub, seed, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(testManifest())
	sig, err := Sign(raw, seed)
	if err != nil {
		t.Fatal(err)
	}
	m, err := Verify(raw, sig, pub)
	if err != nil {
		t.Fatal(err)
	}
	if m.ImageRef() != "ghcr.io/slopapalooza/it-kajigger:1.4.0@sha256:"+strings.Repeat("a", 64) {
		t.Errorf("ImageRef = %s", m.ImageRef())
	}
	if p, _ := PublicKeyOf(seed); p != pub {
		t.Error("PublicKeyOf does not match GenerateKey")
	}

	// A changed byte, another key, no key, or a malformed signature must all fail.
	tampered := []byte(strings.Replace(string(raw), "1.4.0", "1.4.1", 1))
	if _, err := Verify(tampered, sig, pub); err == nil {
		t.Error("tampered manifest verified")
	}
	other, _, _ := GenerateKey()
	if _, err := Verify(raw, sig, other); err == nil {
		t.Error("manifest verified with another key")
	}
	if _, err := Verify(raw, sig, ""); err == nil {
		t.Error("manifest verified without a key")
	}
	if _, err := Verify(raw, "bm90IGEgc2lnbmF0dXJl", pub); err == nil {
		t.Error("malformed signature accepted")
	}
}

func TestValidateRejectsWhatDockerMustNotSee(t *testing.T) {
	cases := map[string]func(*Manifest){
		"tag instead of digest": func(m *Manifest) { m.Digest = "latest" },
		"option as image":       func(m *Manifest) { m.Image = "--privileged" },
		"space in image":        func(m *Manifest) { m.Image = "ghcr.io/x y" },
		"not a release":         func(m *Manifest) { m.Version = "dev" },
		"bad updater digest":    func(m *Manifest) { m.UpdaterDigest = "sha256:abc" },
		"path in asset":         func(m *Manifest) { m.AgentBuilds[0].Asset = "../../etc/passwd" },
		"unknown component":     func(m *Manifest) { m.AgentBuilds[0].Component = "remote" },
		"huge build":            func(m *Manifest) { m.AgentBuilds[0].Size = 1 << 40 },
		"linux build":           func(m *Manifest) { m.AgentBuilds[0].OS = "linux" },
	}
	for name, mutate := range cases {
		m := testManifest()
		mutate(&m)
		if err := m.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	good := testManifest()
	good.Image, good.UpdaterImage = "localhost:5097/it-kajigger", "localhost:5097/it-kajigger-updater"
	if err := good.Validate(); err != nil {
		t.Errorf("local registry refused: %v", err)
	}
}
