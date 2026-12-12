package rmm

import "testing"

func TestVolumeKeyAndMatch(t *testing.T) {
	for in, want := range map[string]string{"C:": "C:", ` E:\ `: "E:", `D:\Mounts\Archive\`: `D:\Mounts\Archive`, "/": "/", "/srv/backup/": "/srv/backup", "": ""} {
		if got := volumeKey(in); got != want {
			t.Errorf("volumeKey(%q) = %q, want %q", in, got, want)
		}
	}
	excluded := []string{"e:", `D:\Mounts\Archive`}
	for name, want := range map[string]bool{"E:": true, `E:\`: true, "C:": false, `d:\mounts\archive`: true, `D:\Mounts`: false, "": false} {
		if got := volumeExcluded(excluded, name); got != want {
			t.Errorf("volumeExcluded(%q) = %v, want %v", name, got, want)
		}
	}
}
