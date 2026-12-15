// Package schema embeds the stable JSON Schema document.
package schema

import _ "embed"

// JSON is schema/dinf.schema.json, also printed by `dinf --schema`.
//
//go:embed dinf.schema.json
var JSON []byte
