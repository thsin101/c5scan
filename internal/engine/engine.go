package engine

import (
	"context"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"github.com/open-policy-agent/opa/v1/rego"

	"github.com/thsin101/c5scan/internal/finding"
	"github.com/thsin101/c5scan/internal/tfplan"
)

// Engine holds the compiled policies.
type Engine struct {
	query   rego.PreparedEvalQuery
	ruleIDs []string
}

// New compiles all non-test Rego files in policyFS.
func New(ctx context.Context, policyFS fs.FS) (*Engine, error) {
	opts := []func(*rego.Rego){rego.Query("data.c5scan.aws")}

	err := fs.WalkDir(policyFS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".rego") || strings.HasSuffix(path, "_test.rego") {
			return nil
		}
		src, err := fs.ReadFile(policyFS, path)
		if err != nil {
			return err
		}
		opts = append(opts, rego.Module(path, string(src)))
		return nil
	})

	if err != nil {
		return nil, fmt.Errorf("load policies: %w", err)
	}
	if len(opts) == 1 {
		return nil, fmt.Errorf("no policies found")
	}

	pq, err := rego.New(opts...).PrepareForEval(ctx)
	if err != nil {
		return nil, fmt.Errorf("compile policies: %w", err)
	}

	ruleIDs, err := loadRuleIDs(ctx, pq)
	if err != nil {
		return nil, err
	}
	return &Engine{query: pq, ruleIDs: ruleIDs}, nil
}

// loadRuleIDs lists all rules and fails if one has missing or wrong metadata.
func loadRuleIDs(ctx context.Context, pq rego.PreparedEvalQuery) ([]string, error) {
	rs, err := pq.Eval(ctx, rego.EvalInput(map[string]any{}))
	if err != nil {
		return nil, fmt.Errorf("list rules: %w", err)
	}
	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return nil, fmt.Errorf("no rules found")
	}
	rules, ok := rs[0].Expressions[0].Value.(map[string]any)
	if !ok || len(rules) == 0 {
		return nil, fmt.Errorf("no rules found")
	}

	ids := make([]string, 0, len(rules))
	for name, result := range rules {
		id := "aws." + name
		r, _ := result.(map[string]any)
		meta, _ := r["metadata"].(map[string]any)
		if got, _ := meta["id"].(string); got != id {
			return nil, fmt.Errorf("rule %s: metadata id is %q", id, got)
		}
		for _, key := range []string{"title", "severity"} {
			if s, _ := meta[key].(string); s == "" {
				return nil, fmt.Errorf("rule %s: metadata %s is missing", id, key)
			}
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, nil
}

// RuleIDs returns the sorted IDs of all compiled rules.
func (e *Engine) RuleIDs() []string {
	return e.ruleIDs
}

// Evaluate runs all policies against every resource in the plan.
func (e *Engine) Evaluate(ctx context.Context, plan *tfplan.Plan) ([]finding.Finding, error) {
	var out []finding.Finding

	for _, rc := range plan.ResourceChanges {
		if rc.Mode != "managed" || rc.IsDeletion() {
			continue
		}

		input := map[string]any{
			"address":       rc.Address,
			"type":          rc.Type,
			"actions":       rc.Change.Actions,
			"after":         rc.Change.RedactedAfter(),
			"after_unknown": rc.Change.AfterUnknown,
		}

		rs, err := e.query.Eval(ctx, rego.EvalInput(input))
		if err != nil {
			return nil, fmt.Errorf("evaluate %s: %w", rc.Address, err)
		}
		if len(rs) == 0 || len(rs[0].Expressions) == 0 {
			continue
		}

		rules, ok := rs[0].Expressions[0].Value.(map[string]any)
		if !ok {
			continue
		}
		for name, result := range rules {
			out = append(out, toFindings("aws."+name, rc.Address, result)...)
		}
	}

	// Maps have no fixed order in Go: sort for stable output
	sort.Slice(out, func(i, j int) bool {
		if out[i].Address != out[j].Address {
			return out[i].Address < out[j].Address
		}
		if out[i].RuleID != out[j].RuleID {
			return out[i].RuleID < out[j].RuleID
		}
		return out[i].Message < out[j].Message
	})
	return out, nil
}

// toFindings converts one rule result into findings.
func toFindings(ruleID, address string, result any) []finding.Finding {
	r, ok := result.(map[string]any)
	if !ok {
		return nil
	}

	// Rule does not apply to this resource type
	if applies, _ := r["applies"].(bool); !applies {
		return nil
	}

	meta, _ := r["metadata"].(map[string]any)
	title, _ := meta["title"].(string)
	severity, _ := meta["severity"].(string)

	newFinding := func(status finding.Status, msg string) finding.Finding {
		return finding.Finding{
			RuleID: ruleID, Title: title, Severity: severity,
			Address: address, Status: status, Message: msg,
		}
	}

	var out []finding.Finding
	for _, msg := range asStrings(r["deny"]) {
		out = append(out, newFinding(finding.StatusFail, msg))
	}
	for _, msg := range asStrings(r["unknown"]) {
		out = append(out, newFinding(finding.StatusUnknown, msg))
	}
	for _, msg := range asStrings(r["warn"]) {
		out = append(out, newFinding(finding.StatusWarn, msg))
	}

	if len(out) == 0 {
		out = append(out, newFinding(finding.StatusPass, "ok"))
	}
	return out
}

// asStrings converts a Rego set (decoded as []any) to []string.
func asStrings(v any) []string {
	items, _ := v.([]any)
	var out []string
	for _, it := range items {
		if s, ok := it.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
