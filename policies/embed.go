package policies

import "embed"

// FS contains all Rego files, including tests.
//
//go:embed aws/*.rego lib/*.rego
var FS embed.FS
