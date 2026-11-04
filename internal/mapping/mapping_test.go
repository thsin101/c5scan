package mapping

import (
	"context"
	"strings"
	"testing"

	"github.com/thsin101/c5scan/internal/engine"
	"github.com/thsin101/c5scan/internal/finding"
	"github.com/thsin101/c5scan/mappings"
	"github.com/thsin101/c5scan/policies"
)

func TestParseRejectsInvalid(t *testing.T) {
	tests := []struct {
		name, src string
	}{
		{"bad yaml", "a: [\n"},
		{"unknown field", "aws.a: {criterion: CRY-05, title: t, basis: related_to, typo: x}\n"},
		{"no criterion", "aws.a: {title: t, basis: related_to}\n"},
		{"no title", "aws.a: {criterion: CRY-05, basis: related_to}\n"},
		{"no basis", "aws.a: {criterion: CRY-05, title: t}\n"},
		{"bad basis", "aws.a: {criterion: CRY-05, title: t, basis: maybe}\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Parse(strings.NewReader(tt.src)); err == nil {
				t.Fatal("want error, got nil")
			}
		})
	}
}

func TestCheck(t *testing.T) {
	c := Catalogue{"aws.a": {Criterion: "CRY-05", Title: "t", Basis: BasisRelatedTo}}

	if err := c.Check([]string{"aws.a"}); err != nil {
		t.Errorf("complete mapping: %v", err)
	}
	if err := c.Check([]string{"aws.a", "aws.b"}); err == nil {
		t.Error("rule without mapping: want error, got nil")
	}
	if err := c.Check(nil); err == nil {
		t.Error("mapping without rule: want error, got nil")
	}
}

func TestApply(t *testing.T) {
	c := Catalogue{"aws.a": {Criterion: "CRY-05", Title: "t", Basis: BasisRelatedTo}}
	findings := []finding.Finding{{RuleID: "aws.a"}}

	c.Apply(findings)

	if findings[0].Criterion != "CRY-05" || findings[0].Basis != BasisRelatedTo {
		t.Errorf("got %+v", findings[0])
	}
}

// The shipped mapping must match the shipped rules exactly.
func TestShippedMappingMatchesRules(t *testing.T) {
	c, err := Load(mappings.FS, mappings.C52026)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	e, err := engine.New(context.Background(), policies.FS)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := c.Check(e.RuleIDs()); err != nil {
		t.Error(err)
	}
}
