package tfplan

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
)

type Plan struct {
	FormatVersion    string           `json:"format_version"`
	TerraformVersion string           `json:"terraform_version"`
	ResourceChanges  []ResourceChange `json:"resource_changes"`
}

type ResourceChange struct {
	Address string `json:"address"`
	Mode    string `json:"mode"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Change  Change `json:"change"`
}

type Change struct {
	Actions        []string       `json:"actions"`
	Before         map[string]any `json:"before"`
	After          map[string]any `json:"after"`
	AfterUnknown   map[string]any `json:"after_unknown"`
	AfterSensitive any            `json:"after_sensitive"`
}

func Parse(r io.Reader) (*Plan, error) {
	var p Plan
	if err := json.NewDecoder(r).Decode(&p); err != nil {
		return nil, fmt.Errorf("decode plan: %w", err)
	}
	return &p, nil
}

func Load(path string) (*Plan, error) {
	f, err := os.Open(path) // #nosec G304 -- the CLI reads the plan file the user names
	if err != nil {
		return nil, fmt.Errorf("open plan: %w", err)
	}
	defer func() { _ = f.Close() }() // read-only: a Close error cannot lose data
	return Parse(f)
}

func (rc ResourceChange) IsDeletion() bool {
	return slices.Contains(rc.Change.Actions, "delete") &&
		!slices.Contains(rc.Change.Actions, "create")
}
