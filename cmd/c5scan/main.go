package main

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/thsin101/c5scan/internal/engine"
	"github.com/thsin101/c5scan/internal/finding"
	"github.com/thsin101/c5scan/internal/mapping"
	"github.com/thsin101/c5scan/internal/tfplan"
	"github.com/thsin101/c5scan/mappings"
	"github.com/thsin101/c5scan/policies"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: c5scan <plan.json>")
		os.Exit(2)
	}
	ctx := context.Background()

	plan, err := tfplan.Load(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	e, err := engine.New(ctx, policies.FS)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	catalogue, err := mapping.Load(mappings.FS, mappings.C52026)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	if err := catalogue.Check(e.RuleIDs()); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	findings, err := e.Evaluate(ctx, plan)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	catalogue.Apply(findings)

	failed := false
	for _, f := range findings {
		fmt.Printf("%-8s %-16s %-37s %s\n", strings.ToUpper(string(f.Status)), criterion(f), f.RuleID, f.Address)
		if f.Status.Failing(false) {
			failed = true
		}
	}
	if failed {
		os.Exit(1)
	}
}

// criterion marks criteria the rule is only related to.
func criterion(f finding.Finding) string {
	if f.Basis == mapping.BasisRelatedTo {
		return f.Criterion + " (related)"
	}
	return f.Criterion
}
