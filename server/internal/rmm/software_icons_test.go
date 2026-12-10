package rmm

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"image"
	"image/color"
	"image/png"
	"strings"
	"testing"
)

func iconPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	img.Set(1, 1, color.NRGBA{R: 200, G: 10, B: 10, A: 128})
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func hashOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestCleanIcon(t *testing.T) {
	good := iconPNG(t, 32, 32)
	out, err := cleanIcon(hashOf(good), base64.StdEncoding.EncodeToString(good))
	if err != nil {
		t.Fatalf("good icon refused: %v", err)
	}
	img, err := png.Decode(bytes.NewReader(out))
	if err != nil || img.Bounds().Dx() != 32 || img.Bounds().Dy() != 32 {
		t.Fatalf("re-encoded icon: %v %v", err, img)
	}
	if _, _, _, a := img.At(1, 1).RGBA(); a == 0 || a == 0xffff {
		t.Fatalf("alpha not kept: %d", a)
	}

	big := iconPNG(t, 65, 65)
	// Extra bytes after IEND still decode but no longer match a hash taken without them.
	trailing := append(append([]byte{}, good...), []byte("<script>")...)
	cases := map[string][2]string{
		"bad hash":       {"ABC", base64.StdEncoding.EncodeToString(good)},
		"wrong hash":     {hashOf([]byte("x")), base64.StdEncoding.EncodeToString(good)},
		"not base64":     {hashOf(good), "***"},
		"not png":        {hashOf([]byte("GIF89a")), base64.StdEncoding.EncodeToString([]byte("GIF89a"))},
		"too wide":       {hashOf(big), base64.StdEncoding.EncodeToString(big)},
		"too many bytes": {strings.Repeat("a", 64), base64.StdEncoding.EncodeToString(make([]byte, maxIconBytes+1))},
		"trailing data":  {hashOf(good), base64.StdEncoding.EncodeToString(trailing)},
	}
	for name, c := range cases {
		if _, err := cleanIcon(c[0], c[1]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Trailing data with its own matching hash is accepted, but the stored copy is pixels only.
	out, err = cleanIcon(hashOf(trailing), base64.StdEncoding.EncodeToString(trailing))
	if err != nil {
		t.Fatalf("trailing data refused: %v", err)
	}
	if bytes.Contains(out, []byte("<script>")) {
		t.Fatal("re-encoding kept trailing bytes")
	}
}

func TestValidIconHash(t *testing.T) {
	if !validIconHash(strings.Repeat("0a", 32)) {
		t.Fatal("valid hash refused")
	}
	for _, bad := range []string{"", strings.Repeat("A", 64), strings.Repeat("a", 63), strings.Repeat("g", 64), "../" + strings.Repeat("a", 61)} {
		if validIconHash(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}
