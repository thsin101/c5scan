package main

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/thsin101/c5scan/internal/engine"
	"github.com/thsin101/c5scan/internal/tfplan"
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
	findings, err := e.Evaluate(ctx, plan)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}

	failed := false
	for _, f := range findings {
		fmt.Printf("%-8s %-22s %s\n", strings.ToUpper(string(f.Status)), f.RuleID, f.Address)
		if f.Status.Failing(false) {
			failed = true
		}
	}
	if failed {
		os.Exit(1)
	}
}