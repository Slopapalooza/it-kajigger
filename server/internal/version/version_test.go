package version

import "testing"

func TestCompare(t *testing.T) {
	ordered := []string{"dev", "0.9.9", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2",
		"1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.2.0", "1.10.0", "2.0.0"}
	for i := range ordered {
		for j := range ordered {
			want := 0
			switch {
			case i < j:
				want = -1
			case i > j:
				want = 1
			}
			if i == 0 && j == 0 {
				want = 0
			}
			if got := Compare(ordered[i], ordered[j]); got != want {
				t.Errorf("Compare(%q, %q) = %d, want %d", ordered[i], ordered[j], got, want)
			}
		}
	}
	if Compare("v1.2.3", "1.2.3") != 0 || Compare("1.2.3+build.5", "1.2.3") != 0 {
		t.Error("a v prefix and build metadata must not change the order")
	}
}

func TestIsRelease(t *testing.T) {
	for v, want := range map[string]bool{"1.2.3": true, "1.2.3-beta.1": true, "dev": false, "1.2": false, "1.2.x": false, "": false, "1.2.3-": false,
		"1.2.3-beta 1": false, "1.2.3-a/b": false, "1.2.3-x\nY=1": false} {
		if IsRelease(v) != want {
			t.Errorf("IsRelease(%q) = %v", v, !want)
		}
	}
	if !IsPrerelease("2.0.0-rc.1") || IsPrerelease("2.0.0") {
		t.Error("IsPrerelease")
	}
}
