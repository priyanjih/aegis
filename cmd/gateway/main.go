// Command gateway is the Aegis MCP gateway: a policy enforcement point for
// agent tool calls.
//
// Every request needs a Kubernetes ServiceAccount token minted for the
// configured audience (checked with TokenReview), from an agent listed in
// aegis.yaml. Each tools/call is checked against the Rego policy, tools/list
// responses show only the tools the agent may call, and every decision is
// written as one JSON log line.
package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/open-policy-agent/opa/v1/util"
)

// maxBody caps request bodies. MCP requests are small JSON-RPC messages; the
// gateway buffers each one to inspect it, so it must not accept unbounded input.
const maxBody = 1 << 20

type config struct {
	Identity struct {
		Audience  string `json:"audience"`
		APIServer string `json:"api_server"`
	} `json:"identity"`
	Servers map[string]string `json:"servers"`
	LLM     string            `json:"llm"`
	Agents  map[string]struct {
		Mode string `json:"mode"`
	} `json:"agents"`
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	h, err := setup(context.Background(), cmp.Or(os.Getenv("AEGIS_CONFIG"), "/etc/aegis/aegis.yaml"), log)
	if err != nil {
		log.Error("startup failed", "err", err)
		os.Exit(1)
	}
	// No WriteTimeout: MCP responses can be long-lived SSE streams.
	srv := &http.Server{Addr: cmp.Or(os.Getenv("AEGIS_ADDR"), ":8080"), Handler: h, ReadHeaderTimeout: 10 * time.Second}
	log.Error("server stopped", "err", srv.ListenAndServe())
	os.Exit(1)
}

// setup loads aegis.yaml and the .rego files next to it (tests excluded).
func setup(ctx context.Context, path string, log *slog.Logger) (http.Handler, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg config
	if err := util.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if cfg.Identity.Audience == "" {
		return nil, errors.New("identity.audience is required")
	}
	files := []string{path}
	modules, _ := filepath.Glob(filepath.Join(filepath.Dir(path), "*.rego"))
	for _, m := range modules {
		if !strings.HasSuffix(m, "_test.rego") {
			files = append(files, m)
		}
	}
	if len(files) == 1 {
		return nil, fmt.Errorf("no .rego policy next to %s", path)
	}
	pol, err := loadPolicy(ctx, files)
	if err != nil {
		return nil, err
	}
	ids, err := newTokenReviewer(cfg.Identity.APIServer, cfg.Identity.Audience)
	if err != nil {
		return nil, err
	}
	log.Info("aegis gateway starting", "servers", len(cfg.Servers), "agents", len(cfg.Agents), "policy", pol.version)
	return newHandler(&cfg, ids, pol, log)
}

type gateway struct {
	ids   *tokenReviewer
	pol   *policy
	modes map[string]string // registered agent -> enforce | observe
	log   *slog.Logger
}

func newHandler(cfg *config, ids *tokenReviewer, pol *policy, log *slog.Logger) (http.Handler, error) {
	g := &gateway{ids: ids, pol: pol, modes: map[string]string{}, log: log}
	for agent, a := range cfg.Agents {
		mode := cmp.Or(a.Mode, "enforce")
		if mode != "enforce" && mode != "observe" {
			return nil, fmt.Errorf("agent %s: mode %q, want enforce or observe", agent, a.Mode)
		}
		g.modes[agent] = mode
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })
	for name, raw := range cfg.Servers {
		target, err := endpoint(name, raw)
		if err != nil {
			return nil, err
		}
		if name == "llm" && cfg.LLM != "" {
			return nil, errors.New(`server name "llm" is taken by the llm endpoint`)
		}
		// Exact-path pattern (no trailing slash): every other path under /<name>/ is a 404.
		mux.Handle("/"+name+target.Path, g.mcp(name, proxyTo(target, filterToolsList)))
	}
	if cfg.LLM != "" {
		target, err := endpoint("llm", cfg.LLM)
		if err != nil {
			return nil, err
		}
		mux.Handle("/llm"+target.Path, g.llm(proxyTo(target, nil)))
	}
	return mux, nil
}

// endpoint checks that raw names one endpoint, such as http://k8s-tools.mcp:8000/mcp.
// The gateway serves only that path, so admin APIs next to it (e.g. Ollama's
// /api/delete beside /api/chat) stay unreachable.
func endpoint(name, raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if name == "" || strings.Contains(name, "/") || err != nil || (u.Scheme != "http" && u.Scheme != "https") ||
		u.Host == "" || u.Path == "" || strings.HasSuffix(u.Path, "/") {
		return nil, fmt.Errorf("bad endpoint %q: %q, want scheme://host/endpoint-path", name, raw)
	}
	return u, nil
}

func proxyTo(target *url.URL, modify func(*http.Response) error) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.URL.Path, pr.Out.URL.RawPath = target.Path, "" // the endpoint itself, not target+request path
			pr.SetXForwarded()
			pr.Out.Header.Del("Authorization") // the agent's token is for Aegis; upstreams never see it
		},
		FlushInterval:  -1, // flush every write: MCP responses may be SSE streams
		ModifyResponse: modify,
	}
}

// rpcMsg is the subset of a JSON-RPC request the gateway cares about.
type rpcMsg struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params struct {
		Name      string         `json:"name"`      // tools/call
		Arguments map[string]any `json:"arguments"` // tools/call
	} `json:"params"`
}

// decision is one line of the decision log: what dashboards and audits read.
type decision struct {
	agent, server, method, tool, mode, result string
	args                                      map[string]any
	reasons                                   []string
	status                                    int
}

func (g *gateway) record(r *http.Request, start time.Time, d decision) {
	// ponytail: arguments are logged as sent. Phase 3 redaction rules must cover this log too.
	g.log.Info("decision", "agent", d.agent, "server", d.server, "method", d.method, "tool", d.tool,
		"args", d.args, "decision", d.result, "reasons", d.reasons, "mode", d.mode, "policy", g.pol.version,
		"status", d.status, "ms", time.Since(start).Milliseconds(), "src", r.RemoteAddr)
}

// authenticate resolves the caller to a registered agent, or refuses the request.
func (g *gateway) authenticate(w http.ResponseWriter, r *http.Request, server string, start time.Time) (agent, mode string, ok bool) {
	agent, err := g.ids.identify(r.Context(), bearer(r))
	if err != nil {
		g.record(r, start, decision{server: server, result: "deny", reasons: []string{"unauthenticated: " + err.Error()}, status: 401})
		http.Error(w, "aegis: unauthenticated", http.StatusUnauthorized)
		return "", "", false
	}
	if mode, ok = g.modes[agent]; !ok {
		g.record(r, start, decision{agent: agent, server: server, result: "deny", reasons: []string{"agent is not registered"}, status: 403})
		http.Error(w, "aegis: agent is not registered", http.StatusForbidden)
	}
	return agent, mode, ok
}

func (g *gateway) mcp(server string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		agent, mode, ok := g.authenticate(w, r, server, start)
		if !ok {
			return
		}
		if r.Method != http.MethodPost { // GET opens a server-to-client stream; DELETE ends a session
			next.ServeHTTP(w, r)
			return
		}
		body, ok := readBody(w, r)
		if !ok {
			return
		}
		d := decision{agent: agent, server: server, mode: mode, result: "deny", status: 400}
		var msg rpcMsg
		if bytes.HasPrefix(bytes.TrimSpace(body), []byte("[")) {
			d.reasons = []string{"JSON-RPC batches are not accepted"} // one message, one decision
			g.record(r, start, d)
			http.Error(w, "aegis: JSON-RPC batches are not accepted", http.StatusBadRequest)
			return
		}
		if err := json.Unmarshal(body, &msg); err != nil || msg.Method == "" {
			d.reasons = []string{"not a JSON-RPC request"}
			g.record(r, start, d)
			http.Error(w, "aegis: not a JSON-RPC request", http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		d.method, d.status = msg.Method, http.StatusOK

		switch {
		case msg.Method == "tools/call":
			d.tool, d.args = msg.Params.Name, msg.Params.Arguments
			reasons, err := g.pol.check(r.Context(), map[string]any{"agent": agent, "server": server, "tool": d.tool, "args": d.args})
			switch {
			case err != nil: // fail closed, whatever the mode
				d.reasons = []string{"policy error: " + err.Error()}
			case len(reasons) == 0:
				d.result = "allow"
			case mode == "observe":
				d.result, d.reasons = "would_deny", reasons
			default:
				d.reasons = reasons
			}
			if d.result == "deny" {
				g.record(r, start, d)
				rpcError(w, msg.ID, "aegis denied this call: "+strings.Join(d.reasons, "; "))
				return
			}
			rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
			next.ServeHTTP(rec, r)
			d.status = rec.status
			g.record(r, start, d)
		case msg.Method == "tools/list":
			if mode == "enforce" {
				ctx := r.Context()
				keep := func(tool string) bool { return g.pol.allowed(ctx, agent, server, tool) }
				r = r.WithContext(context.WithValue(ctx, keepKey{}, keep))
			}
			next.ServeHTTP(w, r)
		case passthrough(msg.Method):
			next.ServeHTTP(w, r)
		default: // resources, prompts, completions...: not governed yet, so refused
			d.reasons = []string{"method " + msg.Method + " is not allowed through Aegis"}
			g.record(r, start, d)
			rpcError(w, msg.ID, "aegis denied this call: "+d.reasons[0])
		}
	})
}

// llm guards the model endpoint: identity only, no tool policy.
func (g *gateway) llm(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		agent, _, ok := g.authenticate(w, r, "llm", start)
		if !ok {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		g.log.Info("llm_call", "agent", agent, "status", rec.status, "ms", time.Since(start).Milliseconds())
	})
}

// passthrough lists methods that carry no tool action.
func passthrough(method string) bool {
	switch method {
	case "initialize", "ping", "server/discover":
		return true
	}
	return strings.HasPrefix(method, "notifications/")
}

// rpcError answers with a JSON-RPC error, so MCP clients surface the denial to
// the agent as a failed call instead of a transport crash.
func rpcError(w http.ResponseWriter, id json.RawMessage, message string) {
	if len(id) == 0 { // a notification gets no reply
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": -32001, "message": message}})
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err == nil {
		return body, true
	}
	if errors.As(err, new(*http.MaxBytesError)) {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
	} else {
		http.Error(w, "bad request body", http.StatusBadRequest)
	}
	return nil, false
}

type keepKey struct{}

// filterToolsList drops tools the agent may not call from a tools/list result,
// in JSON and SSE responses alike. Calls are enforced either way; this keeps
// denied tools out of the model's context.
func filterToolsList(resp *http.Response) error {
	keep, ok := resp.Request.Context().Value(keepKey{}).(func(string) bool)
	if !ok {
		return nil
	}
	const limit = 8 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	resp.Body.Close()
	if err != nil {
		return err
	}
	if len(body) > limit {
		return errors.New("tools/list response too large")
	}
	if out, ok := filterTools(body, keep); ok { // application/json
		body = out
	} else { // text/event-stream: one JSON message per data line
		// ponytail: assumes single-line data fields, as the MCP SDKs send. A list
		// that can't be parsed passes unfiltered; tools/call is still enforced.
		lines := bytes.Split(body, []byte("\n"))
		for i, line := range lines {
			if out, ok := filterTools(line, keep); ok {
				lines[i] = out
			}
		}
		body = bytes.Join(lines, []byte("\n"))
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return nil
}

// filterTools rewrites b if it is a JSON-RPC result carrying tools: a whole
// JSON response, or one SSE "data:" line.
func filterTools(b []byte, keep func(string) bool) ([]byte, bool) {
	payload, cr := bytes.CutSuffix(b, []byte("\r"))
	payload, sse := bytes.CutPrefix(payload, []byte("data:"))
	var msg, result map[string]json.RawMessage
	var tools []json.RawMessage
	if json.Unmarshal(payload, &msg) != nil || json.Unmarshal(msg["result"], &result) != nil ||
		json.Unmarshal(result["tools"], &tools) != nil {
		return nil, false
	}
	kept := tools[:0]
	for _, t := range tools {
		var tool struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(t, &tool) == nil && keep(tool.Name) {
			kept = append(kept, t)
		}
	}
	result["tools"], _ = json.Marshal(kept)
	msg["result"], _ = json.Marshal(result)
	out, _ := json.Marshal(msg)
	if sse {
		out = append([]byte("data: "), out...)
	}
	if cr {
		out = append(out, '\r')
	}
	return out, true
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) { s.status = code; s.ResponseWriter.WriteHeader(code) }

// Unwrap lets http.ResponseController reach the real writer, so SSE flushing works.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }
