package mappings

import "embed"

// FS contains one mapping file per C5 catalogue version.
//
//go:embed *.yaml
var FS embed.FS

// C52026 is the mapping file for BSI C5:2026 v1.1.0.
const C52026 = "c5_2026.yaml"
