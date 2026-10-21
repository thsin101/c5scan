package policies

import "embed"

// FS contains all Rego files, including tests.
//
//go:embed aws/*.rego
var FS embed.FS