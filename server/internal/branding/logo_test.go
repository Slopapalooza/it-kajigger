package branding

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"strings"
	"testing"
)

func pngOf(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, color.NRGBA{R: uint8(x), G: uint8(y), B: 200, A: 255})
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestValidateLogoAccepts(t *testing.T) {
	mime, out, w, h, err := ValidateLogo(pngOf(t, 300, 100))
	if err != nil || mime != "image/png" || w != 300 || h != 100 || !bytes.HasPrefix(out, pngMagic) {
		t.Fatalf("png: %s %dx%d %v", mime, w, h, err)
	}
	var j bytes.Buffer
	_ = jpeg.Encode(&j, image.NewRGBA(image.Rect(0, 0, 64, 64)), nil)
	mime, out, _, _, err = ValidateLogo(j.Bytes())
	if err != nil || mime != "image/jpeg" || !bytes.HasPrefix(out, jpegMagic) {
		t.Fatalf("jpeg: %s %v", mime, err)
	}
}

func TestValidateLogoScalesDown(t *testing.T) {
	_, out, w, h, err := ValidateLogo(pngOf(t, 3000, 500))
	if err != nil {
		t.Fatal(err)
	}
	if w != 1200 || h != 200 {
		t.Fatalf("scaled to %dx%d, want 1200x200", w, h)
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(out))
	if err != nil || cfg.Width != 1200 || cfg.Height != 200 {
		t.Fatalf("stored image is %dx%d (%v)", cfg.Width, cfg.Height, err)
	}
}

func TestValidateLogoStripsAppendedData(t *testing.T) {
	data := append(pngOf(t, 40, 40), []byte("<script>alert(1)</script><svg onload=alert(1)>")...)
	_, out, _, _, err := ValidateLogo(data)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, []byte("script")) || bytes.Contains(out, []byte("onload")) {
		t.Error("appended data survived re-encoding")
	}
}

func TestValidateLogoRefuses(t *testing.T) {
	big := make([]byte, MaxLogoBytes+1)
	copy(big, pngMagic)
	for name, c := range map[string]struct {
		data []byte
		want string
	}{
		"empty":     {nil, "empty"},
		"too big":   {big, "larger than"},
		"svg":       {[]byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`), "SVG"},
		"xml svg":   {[]byte(`<?xml version="1.0"?><svg/>`), "SVG"},
		"html":      {[]byte(`<html><body>hi</body></html>`), "PNG, JPEG, or SVG"},
		"gif":       {[]byte("GIF89a....."), "PNG, JPEG, or SVG"},
		"tiny":      {pngOf(t, 8, 8), "too small"},
		"truncated": {pngOf(t, 100, 100)[:60], "could not be read"},
	} {
		_, _, _, _, err := ValidateLogo(c.data)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, c.want)
		}
	}
}
