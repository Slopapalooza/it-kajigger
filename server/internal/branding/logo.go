package branding

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"strings"
)

// Logo limits. Uploads larger than MaxLogoWidth x MaxLogoHeight are scaled down to fit: a logo is shown at most
// about 240 x 56 points, so this leaves room for high-density screens while keeping email small.
const (
	MaxLogoBytes  = 1 << 20 // upload size
	MaxLogoWidth  = 1200
	MaxLogoHeight = 400
	minLogoSide   = 16
	maxDecodeSide = 6000     // refuse to decode anything larger (decompression bombs)
	maxDecodePix  = 12000000 // width x height; a 16-bit PNG this size still needs about 100 MB to decode
	// maxStoredBytes caps the converted logo: it goes inline with every email the server sends.
	maxStoredBytes = 400 << 10
)

var (
	pngMagic  = []byte("\x89PNG\r\n\x1a\n")
	jpegMagic = []byte{0xFF, 0xD8, 0xFF}
)

// ValidateLogo checks an uploaded logo and re-encodes it. Only PNG and JPEG are accepted (the browser converts SVG
// to PNG before uploading, since SVG can carry script). Re-encoding drops metadata and anything appended to the
// image, so what is stored and served is a plain raster image of the type it claims to be.
func ValidateLogo(data []byte) (mime string, out []byte, width, height int, err error) {
	if len(data) == 0 {
		return "", nil, 0, 0, errors.New("the file is empty")
	}
	if len(data) > MaxLogoBytes {
		return "", nil, 0, 0, fmt.Errorf("the logo is larger than %d MB", MaxLogoBytes>>20)
	}
	switch {
	case bytes.HasPrefix(data, pngMagic):
		mime = "image/png"
	case bytes.HasPrefix(data, jpegMagic):
		mime = "image/jpeg"
	default:
		head := strings.ToLower(string(data[:min(len(data), 1024)]))
		if strings.Contains(head, "<svg") || strings.HasPrefix(strings.TrimSpace(head), "<?xml") {
			return "", nil, 0, 0, errors.New("upload SVG logos from the Settings page, which converts them to PNG; the server accepts PNG and JPEG only")
		}
		return "", nil, 0, 0, errors.New("the logo must be a PNG, JPEG, or SVG image")
	}
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return "", nil, 0, 0, errors.New("the image could not be read; it may be damaged")
	}
	if cfg.Width < minLogoSide || cfg.Height < minLogoSide {
		return "", nil, 0, 0, fmt.Errorf("the logo is too small (%d x %d pixels); use at least %d pixels on each side", cfg.Width, cfg.Height, minLogoSide)
	}
	if cfg.Width > maxDecodeSide || cfg.Height > maxDecodeSide || cfg.Width*cfg.Height > maxDecodePix {
		return "", nil, 0, 0, fmt.Errorf("the logo is too large (%d x %d pixels); use at most %d pixels on each side", cfg.Width, cfg.Height, maxDecodeSide)
	}
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return "", nil, 0, 0, errors.New("the image could not be read; it may be damaged")
	}
	img = fit(img, MaxLogoWidth, MaxLogoHeight)
	var buf bytes.Buffer
	if mime == "image/png" {
		err = (&png.Encoder{CompressionLevel: png.BestCompression}).Encode(&buf, img)
	} else {
		err = jpeg.Encode(&buf, img, &jpeg.Options{Quality: 90})
	}
	if err != nil {
		return "", nil, 0, 0, err
	}
	if buf.Len() > maxStoredBytes {
		return "", nil, 0, 0, fmt.Errorf("the logo is too detailed for email (%d KB after resizing; at most %d KB); use a simpler or smaller image",
			buf.Len()>>10, maxStoredBytes>>10)
	}
	b := img.Bounds()
	return mime, buf.Bytes(), b.Dx(), b.Dy(), nil
}

// fit scales img down (never up) to fit in maxW x maxH, averaging the source pixels each target pixel covers.
func fit(img image.Image, maxW, maxH int) image.Image {
	sb := img.Bounds()
	sw, sh := sb.Dx(), sb.Dy()
	if sw <= maxW && sh <= maxH {
		return img
	}
	scale := min(float64(maxW)/float64(sw), float64(maxH)/float64(sh))
	dw, dh := max(1, int(float64(sw)*scale+0.5)), max(1, int(float64(sh)*scale+0.5))
	dst := image.NewRGBA(image.Rect(0, 0, dw, dh))
	for dy := range dh {
		y0, y1 := dy*sh/dh, max((dy+1)*sh/dh, dy*sh/dh+1)
		for dx := range dw {
			x0, x1 := dx*sw/dw, max((dx+1)*sw/dw, dx*sw/dw+1)
			var r, g, b, a, n uint64
			for y := y0; y < y1; y++ {
				for x := x0; x < x1; x++ {
					cr, cg, cb, ca := img.At(sb.Min.X+x, sb.Min.Y+y).RGBA() // premultiplied, 16-bit
					r, g, b, a, n = r+uint64(cr), g+uint64(cg), b+uint64(cb), a+uint64(ca), n+1
				}
			}
			i := dst.PixOffset(dx, dy)
			dst.Pix[i+0] = uint8(r / n >> 8)
			dst.Pix[i+1] = uint8(g / n >> 8)
			dst.Pix[i+2] = uint8(b / n >> 8)
			dst.Pix[i+3] = uint8(a / n >> 8)
		}
	}
	return dst
}
