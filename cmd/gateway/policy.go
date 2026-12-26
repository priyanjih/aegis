package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

// policy is the embedded OPA engine. It loads aegis.yaml, which becomes policy data
// (data.agents), and every .rego file next to it: aegis.rego and custom rules.
type policy struct {
	deny, toolAllowed rego.PreparedEvalQuery
	version           string // sha256 of the loaded files, stamped on every decision
}

func loadPolicy(ctx context.Context, path string) (*policy, error) {
	dir := filepath.Dir(path)
	files := []string{path, filepath.Join(dir, "aegis.rego")}
	modules, _ := filepath.Glob(filepath.Join(dir, "*.rego"))
	for _, m := range modules {
		if filepath.Base(m) != "aegis.rego" && !strings.HasSuffix(m, "_test.rego") {
			files = append(files, m)
		}
	}
	h := sha256.New()
	for i, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		h.Write(b)
		if i < 2 {
			continue
		}
		// In package aegis, a custom rule could widen a rule there and allow more.
		mod, err := ast.ParseModule(f, string(b))
		if err != nil {
			return nil, err
		}
		if mod.Package.Path.String() != "data.custom" {
			return nil, fmt.Errorf("%s: rules of your own must be in package custom", f)
		}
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
func (p *policy) check(ctx context.Context, in map[string]any) (_ []string, err error) {
	defer func() {
		if r := recover(); r != nil { // OPA panics on some numbers; the call still needs its log line
			err = fmt.Errorf("the policy engine failed: %.100v", r)
		}
	}()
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
