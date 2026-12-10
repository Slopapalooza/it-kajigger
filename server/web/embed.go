// Package web embeds the built single-page UI (output of `npm run build` in ../web).
package web

import "embed"

//go:embed all:dist
var Dist embed.FS
