// Package webroot embeds the application's static CSS and vendored JS assets
// into the single binary.
package webroot

import (
	"embed"
	"io/fs"
)

//go:embed css js/htmx.min.js
var files embed.FS

// FS exposes the embedded static assets rooted at webroot/.
var FS fs.FS = files
