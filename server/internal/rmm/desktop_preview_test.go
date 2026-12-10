package rmm

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"strings"
	"testing"
	"time"
)

func TestDesktopPreviewPolicy(t *testing.T) {
	off := DesktopPreviewPolicy{}.resolved()
	if off.Enabled || off.NotifyUser || off.IntervalMinutes != 5 || off.Keep != 1 {
		t.Fatalf("defaults: %+v", off)
	}
	if (DesktopPreviewPolicy{}).agentSection() != nil {
		t.Fatal("previews off must add nothing to the agent's policy")
	}
	on := DesktopPreviewPolicy{Enabled: true, IntervalMinutes: 1, Keep: 50, NotifyUser: true}.resolved()
	if on.IntervalMinutes != 2 || on.Keep != 12 {
		t.Fatalf("clamped: %+v", on)
	}
	sec := DesktopPreviewPolicy{Enabled: true, IntervalMinutes: 10, Keep: 3}.agentSection()
	if sec["enabled"] != true || sec["interval_minutes"] != 10 || sec["notify_user"] != false || sec["keep"] != nil {
		t.Fatalf("agent section: %v", sec)
	}
	for _, bad := range []DesktopPreviewPolicy{{IntervalMinutes: 1}, {IntervalMinutes: 61}, {Keep: 13}, {Keep: -1}} {
		if bad.validate() == nil {
			t.Errorf("%+v should be refused", bad)
		}
	}
	for _, ok := range []DesktopPreviewPolicy{{}, {Enabled: true, IntervalMinutes: 2, Keep: 12}, {IntervalMinutes: 60, Keep: 1}} {
		if err := ok.validate(); err != nil {
			t.Errorf("%+v: %v", ok, err)
		}
	}
}

func testJPEG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, color.RGBA{uint8(x), uint8(y), 128, 255})
		}
	}
	var b bytes.Buffer
	if err := jpeg.Encode(&b, img, &jpeg.Options{Quality: 70}); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestReencodePreview(t *testing.T) {
	src := testJPEG(t, 320, 180)
	out, w, h, err := reencodePreview(src)
	if err != nil || w != 320 || h != 180 {
		t.Fatalf("reencode: %v %dx%d", err, w, h)
	}
	if bytes.Equal(out, src) {
		t.Fatal("the picture must be encoded again, not passed through")
	}
	if _, err := jpeg.DecodeConfig(bytes.NewReader(out)); err != nil {
		t.Fatalf("output is not a JPEG: %v", err)
	}

	var p bytes.Buffer
	_ = png.Encode(&p, image.NewRGBA(image.Rect(0, 0, 4, 4)))
	cut := src[:len(src)/2]
	for name, bad := range map[string][]byte{"empty": nil, "png": p.Bytes(), "cut": cut, "text": []byte("hello"),
		"huge": make([]byte, previewMaxBytes+1)} {
		if _, _, _, err := reencodePreview(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Dimensions are checked before anything is decoded.
	big := testJPEG(t, 8, 8)
	i := bytes.Index(big, []byte{0xFF, 0xC0})
	big[i+5], big[i+6] = 0x7F, 0xFF // height 32767
	if _, _, _, err := reencodePreview(big); err == nil || !strings.Contains(err.Error(), "not accepted") {
		t.Fatalf("oversized dimensions: %v", err)
	}
}

func TestPreviewTimeAndText(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if got := previewTime("2026-12-01T09:58:00Z", now); !got.Equal(now.Add(-2 * time.Minute)) {
		t.Fatalf("plausible time: %v", got)
	}
	for _, s := range []string{"", "soon", "2026-12-01T11:00:00Z", "2026-11-30T10:00:00Z"} {
		if got := previewTime(s, now); !got.Equal(now) {
			t.Errorf("%q: %v", s, got)
		}
	}
	if got := previewText("  CORP\\jo\r\n\x1b[31m ", 200); got != "CORP\\jo   [31m" {
		t.Fatalf("cleaned: %q", got)
	}
	if got := previewText(strings.Repeat("é", 400), 300); len([]rune(got)) != 300 {
		t.Fatalf("clipped to %d characters", len([]rune(got)))
	}
	if got := previewText("a\xffb", 10); got != "ab" {
		t.Fatalf("invalid UTF-8: %q", got)
	}
}

func TestPreviewMemory(t *testing.T) {
	p := &previewMemory{viewed: map[[2]int64]time.Time{}, requests: map[int64]previewRequest{}}
	now := time.Now()
	if !p.shouldAudit(1, 7, now) {
		t.Fatal("the first view is audited")
	}
	if p.shouldAudit(1, 7, now.Add(time.Minute)) {
		t.Fatal("a view a minute later is not audited again")
	}
	if !p.shouldAudit(2, 7, now.Add(time.Minute)) || !p.shouldAudit(1, 8, now.Add(time.Minute)) {
		t.Fatal("another technician or device is audited")
	}
	if !p.shouldAudit(1, 7, now.Add(previewAuditEvery)) {
		t.Fatal("audited again after the quarter hour")
	}

	req, ok := p.startRequest(7, 1, now)
	if !ok || len(req.id) != 24 {
		t.Fatalf("request: %+v %v", req, ok)
	}
	if _, ok := p.startRequest(7, 2, now.Add(5*time.Second)); ok {
		t.Fatal("a second request within the gap is refused")
	}
	if got, ok := p.pending(7, now.Add(time.Second)); !ok || got.id != req.id {
		t.Fatal("the request is pending")
	}
	if p.finishRequest(7, "other") != 0 || p.finishRequest(7, "") != 0 {
		t.Fatal("only the request's own id answers it")
	}
	if p.finishRequest(7, req.id) != 1 {
		t.Fatal("the answer names who asked")
	}
	if _, ok := p.pending(7, now); ok || p.finishRequest(7, req.id) != 0 {
		t.Fatal("an answered request is forgotten")
	}
	old, _ := p.startRequest(9, 1, now)
	if _, ok := p.pending(9, now.Add(previewRequestTTL)); ok {
		t.Fatal("an unanswered request expires")
	}
	if p.finishRequest(9, old.id) != 0 {
		t.Fatal("an expired request is gone")
	}
}

func TestPreviewPictureGap(t *testing.T) {
	p := &previewMemory{viewed: map[[2]int64]time.Time{}, requests: map[int64]previewRequest{}, pictures: map[int64]time.Time{}}
	now := time.Now()
	if !p.takePicture(1, false, now) {
		t.Fatal("the first picture was refused")
	}
	if p.takePicture(1, false, now.Add(5*time.Second)) {
		t.Error("an unasked picture 5 seconds later was taken")
	}
	if !p.takePicture(1, true, now.Add(6*time.Second)) {
		t.Error("a requested picture was refused")
	}
	if !p.takePicture(2, false, now.Add(7*time.Second)) {
		t.Error("another device's picture was refused")
	}
	if !p.takePicture(1, false, now.Add(6*time.Second+previewPictureGap)) {
		t.Error("a picture after the gap was refused")
	}
}
