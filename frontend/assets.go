// Package frontend embeds the compiled graphical interface (frontend/dist).
//
// dist is produced by "npm run build" (scripts/build.sh); without it only
// .gitkeep is embedded and the executable falls back to the command line.
package frontend

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// Dist returns the interface files, at the root.
func Dist() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		panic(err)
	}
	return sub
}
