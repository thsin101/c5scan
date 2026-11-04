package engine

import (
	"context"
	"testing"
	"testing/fstest"

	"github.com/thsin101/c5scan/internal/finding"
	"github.com/thsin101/c5scan/internal/tfplan"
	"github.com/thsin101/c5scan/policies"
)

func TestNewRejectsBadMetadata(t *testing.T) {
	tests := []struct {
		name, src string
	}{
		{"missing", "package c5scan.aws.bad\n"},
		{"wrong id", `package c5scan.aws.bad
metadata := {"id": "aws.other", "title": "t", "severity": "low"}
`},
		{"no severity", `package c5scan.aws.bad
metadata := {"id": "aws.bad", "title": "t"}
`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := tt.src + "applies if input.type == \"x\"\n"
			policyFS := fstest.MapFS{"bad.rego": {Data: []byte(src)}}
			if _, err := New(context.Background(), policyFS); err == nil {
				t.Fatal("want error, got nil")
			}
		})
	}
}

func TestEvaluateCarriesMetadata(t *testing.T) {
	ctx := context.Background()

	e, err := New(ctx, policies.FS)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	plan, err := tfplan.Load("testdata/plan_rds.json")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	got, err := e.Evaluate(ctx, plan)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	for _, f := range got {
		if f.Title == "" || f.Severity == "" {
			t.Errorf("%s %s: missing title or severity: %+v", f.RuleID, f.Address, f)
		}
	}
}

func TestEvaluate(t *testing.T) {
	ctx := context.Background()

	e, err := New(ctx, policies.FS)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	plan, err := tfplan.Load("testdata/plan_rds.json")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	t.Logf("resources in plan: %d", len(plan.ResourceChanges))
	got, err := e.Evaluate(ctx, plan)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}

	// S3 bucket: rule does not apply. Deleted DB: skipped.
	want := map[string]finding.Status{
		"aws_db_instance.plain":  finding.StatusFail,
		"aws_db_instance.secure": finding.StatusPass,
	}
	if len(got) != len(want) {
		t.Fatalf("want %d findings, got %d: %+v", len(want), len(got), got)
	}
	for _, f := range got {
		if f.Status != want[f.Address] {
			t.Errorf("%s: status %q, want %q", f.Address, f.Status, want[f.Address])
		}
	}
}