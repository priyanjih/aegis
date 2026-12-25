package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/open-policy-agent/opa/v1/rego"
)

// policy is the embedded OPA engine. Files are .rego modules plus aegis.yaml,
// which becomes policy data (data.agents), so the registry lives in one place.
type policy struct {
	deny, toolAllowed rego.PreparedEvalQuery
	version           string // sha256 of the loaded files, stamped on every decision
}

func loadPolicy(ctx context.Context, files []string) (*policy, error) {
	h := sha256.New()
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		h.Write(b)
	}
	prepare := func(q string) (rego.PreparedEvalQuery, error) {
		return rego.New(rego.Query(q), rego.Load(files, nil)).PrepareForEval(ctx)
	}
	deny, err := prepare("data.aegis.deny")
	if err != nil {
		return nil, err
	}
	allowed, err := prepare("data.aegis.tool_allowed")
	if err != nil {
		return nil, err
	}
	return &policy{deny: deny, toolAllowed: allowed, version: hex.EncodeToString(h.Sum(nil))[:12]}, nil
}

// check returns the deny reasons for one call; empty means allowed. Any error
// is returned to the caller, which must treat it as a deny (fail closed).
func (p *policy) check(ctx context.Context, in map[string]any) ([]string, error) {
	rs, err := p.deny.Eval(ctx, rego.EvalInput(in))
	if err != nil {
		return nil, err
	}
	if len(rs) != 1 || len(rs[0].Expressions) != 1 {
		return nil, errors.New("policy defines no data.aegis.deny")
	}
	set, ok := rs[0].Expressions[0].Value.([]any)
	if !ok {
		return nil, fmt.Errorf("data.aegis.deny is %T, want a set", rs[0].Expressions[0].Value)
	}
	reasons := make([]string, 0, len(set))
	for _, r := range set {
		reason := fmt.Sprint(r)
		if len(reason) > maxReason { // it may repeat an argument
			reason = strings.ToValidUTF8(reason[:maxReason], "") + "..."
		}
		reasons = append(reasons, reason)
	}
	slices.Sort(reasons)
	return reasons, nil
}

func (p *policy) allowed(ctx context.Context, agent, server, tool string) bool {
	rs, err := p.toolAllowed.Eval(ctx, rego.EvalInput(map[string]any{"agent": agent, "server": server, "tool": tool}))
	return err == nil && len(rs) == 1 && rs[0].Expressions[0].Value == true
}
