// Package webroot embeds the application's static CSS and vendored JS assets
// into the single binary.
//
// Vendored JavaScript manifest:
//   - webroot/js/htmx.min.js: htmx.org@2.0.4 (https://unpkg.com/htmx.org@2.0.4/dist/htmx.min.js)
//     verified against webroot/js/SHA256SUMS.
package webroot

import (
	"embed"
	"io/fs"
)

//go:embed css js/htmx.min.js
var files embed.FS

// FS exposes the embedded static assets rooted at webroot/.
var FS fs.FS = files
