package webui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var rawFS embed.FS

// DistFS returns the embedded web-dashboard static filesystem rooted at dist/.
func DistFS() (fs.FS, error) {
	return fs.Sub(rawFS, "dist")
}
