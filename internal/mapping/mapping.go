package mapping

import (
	"fmt"
	"io"
	"io/fs"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/thsin101/c5scan/internal/finding"
)

const (
	BasisCustomerCriterion = "customer_criterion"
	BasisRelatedTo         = "related_to"
)

// Entry links one rule to a C5 criterion.
type Entry struct {
	Criterion string `yaml:"criterion"`
	Title     string `yaml:"title"`
	Basis     string `yaml:"basis"`
}

// Catalogue maps rule IDs to their entries.
type Catalogue map[string]Entry

// Parse decodes and validates a mapping file.
func Parse(r io.Reader) (Catalogue, error) {
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true) // a typo in a field name must not go unnoticed

	var c Catalogue
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("decode mapping: %w", err)
	}
	for id, e := range c {
		if e.Criterion == "" || e.Title == "" {
			return nil, fmt.Errorf("mapping %s: criterion and title are required", id)
		}
		if e.Basis != BasisCustomerCriterion && e.Basis != BasisRelatedTo {
			return nil, fmt.Errorf("mapping %s: invalid basis %q", id, e.Basis)
		}
	}
	return c, nil
}

// Load reads a mapping file from fsys.
func Load(fsys fs.FS, name string) (Catalogue, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, fmt.Errorf("open mapping: %w", err)
	}
	defer func() { _ = f.Close() }() // read-only: a Close error cannot lose data
	return Parse(f)
}

// Check fails if a rule has no mapping or a mapping has no rule.
func (c Catalogue) Check(ruleIDs []string) error {
	var problems []string
	for _, id := range ruleIDs {
		if _, ok := c[id]; !ok {
			problems = append(problems, "rule without mapping: "+id)
		}
	}
	for id := range c {
		if !slices.Contains(ruleIDs, id) {
			problems = append(problems, "mapping without rule: "+id)
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("check mapping: %s", strings.Join(problems, "; "))
	}
	return nil
}

// Apply sets the criterion and basis on each finding.
func (c Catalogue) Apply(findings []finding.Finding) {
	for i := range findings {
		e := c[findings[i].RuleID]
		findings[i].Criterion = e.Criterion
		findings[i].Basis = e.Basis
	}
}
