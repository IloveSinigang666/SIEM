// Package web embeds the built React console (web/dist) so the Aegis server
// binary can serve the entire UI with no external files.
package web

import (
	"embed"
)

//go:embed all:dist
var Dist embed.FS
