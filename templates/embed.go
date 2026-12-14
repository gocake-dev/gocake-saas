// Package templates embeds the application's base HTML layouts, elements,
// and Home templates into the single binary.
package templates

import (
	"embed"
	"io/fs"
)

//go:embed layout Home element
var files embed.FS

// FS exposes the embedded base templates.
var FS fs.FS = files
