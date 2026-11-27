// Package mapping embeds the versioned Aplomb → GPO correspondence table
// (aplomb.yaml) so that the executable needs no external file.
package mapping

import _ "embed"

// AplombYAML is the content of mapping/aplomb.yaml.
//
//go:embed aplomb.yaml
var AplombYAML []byte
