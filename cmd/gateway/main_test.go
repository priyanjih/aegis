package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/open-policy-agent/opa/v1/tester"
)

const listBody = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`

func callBody(tool string) string {
	return `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"` + tool + `","arguments":{}}}`
}

func TestGateway(t *testing.T) {
	// Upstream MCP server: tools/list answers as SSE, ping holds an SSE stream
	// open (to prove flushing), everything else gets a JSON result.
	// It reads keys exactly, as the Python MCP SDK does, and records what it got.
	var hits atomic.Int32
	var got atomic.Value // the last request body the upstream received
	release := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "" || r.Header.Get(workloadHeader) != "" {
			t.Error("a token was forwarded upstream")
		}
		b, _ := io.ReadAll(r.Body)
		got.Store(string(b))
		var m map[string]any
		json.Unmarshal(b, &m)
		switch m["method"] {
		case "tools/list":
			w.Header().Set("Content-Type", "text/event-stream")
			switch m["id"] {
			case 3.0: // one message split over two data lines (valid SSE)
				io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":3,\n"+
					"data: \"result\":{\"tools\":[{\"name\":\"get_secret\"}]}}\n\n")
			case 4.0: // a tool whose name a case-insensitive client could read as allowed
				io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{\"tools\":[{\"name\":\"get_secret\",\"Name\":\"get_logs\"}]}}\n\n")
			default:
				io.WriteString(w, "event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"get_logs\"},{\"name\":\"get_secret\"}]}}\r\n\r\n")
			}
		case "ping":
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "data: first\n\n")
			w.(http.Flusher).Flush()
			<-release
		default:
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"jsonrpc":"2.0","id":7,"result":{"upstream":true}}`)
		}
	}))
	defer up.Close()

	// Fake API server answering TokenReview.
	kube := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var tr struct {
			Spec struct {
				Token     string   `json:"token"`
				Audiences []string `json:"audiences"`
			} `json:"spec"`
		}
		json.NewDecoder(r.Body).Decode(&tr)
		user, ok := map[string]string{"sre": "sa:sre", "watcher": "sa:watcher", "deputy": "sa:deputy", "stranger": "sa:stranger"}[tr.Spec.Token]
		json.NewEncoder(w).Encode(map[string]any{"status": map[string]any{
			"authenticated": ok, "audiences": tr.Spec.Audiences, "user": map[string]any{"username": user}}})
	}))
	defer kube.Close()

	idp := newTestIdP(t)

	dir := t.TempDir()
	cfg := fmt.Sprintf(`identity:
  audience: aegis
  api_server: %q
  issuers:
    - {issuer: "https://idp.test", jwks_uri: %q, audience: aegis,
       claims: {user: preferred_username, agent: azp, permissions: groups}}
servers: {k8s: %q}
llm: %q
user_permissions: {k8s/scale_deployment: ops}
agents:
  "sa:sre": {idp_agent: sre-agent, tools: {k8s: [get_logs, scale_deployment]}}
  "sa:watcher": {mode: observe, tools: {k8s: [get_logs]}}
  "sa:deputy": {idp_agent: sre-agent, require_user: true, tools: {k8s: [get_logs]}}
`, kube.URL, idp.jwks.URL+"/certs", up.URL+"/mcp", up.URL+"/api/chat")
	rego, err := os.ReadFile("../../deploy/policy/aegis.rego")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "aegis.yaml"), []byte(cfg), 0o600)
	os.WriteFile(filepath.Join(dir, "aegis.rego"), rego, 0o600)
	var logs logBuffer
	h, err := setup(context.Background(), filepath.Join(dir, "aegis.yaml"), slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	gw := httptest.NewServer(h)
	defer gw.Close()

	post := func(workload, user, path, body string) (*http.Response, string) {
		req, _ := http.NewRequest(http.MethodPost, gw.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if workload != "" {
			req.Header.Set(workloadHeader, workload)
		}
		if user != "" {
			req.Header.Set("Authorization", "Bearer "+user)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}

	rs := jwa.RS256()
	alice := idp.mint(t, idp.key, rs, "alice", []string{"ops"}, nil)
	bob := idp.mint(t, idp.key, rs, "bob", []string{"dev"}, nil)
	otherKey := newKey("k1") // same kid, different key: a forged signature
	tok := func(over map[string]any) string { return idp.mint(t, idp.key, rs, "alice", []string{"ops"}, over) }

	chat := tok(map[string]any{"azp": "chat-app"})

	for _, c := range []struct {
		name, workload, user, body string
		status                     int
		want                       string
		upstream                   bool
	}{
		{"no token", "", "", callBody("get_logs"), 401, "unauthenticated", false},
		{"forged token", "forged", "", callBody("get_logs"), 401, "unauthenticated", false},
		{"unregistered agent", "stranger", "", callBody("get_logs"), 403, "not registered", false},
		{"allowed call", "sre", "", callBody("get_logs"), 200, `"upstream":true`, true},
		{"denied call", "sre", "", callBody("get_secret"), 200, `"error":{"code":-32001,"message":"aegis denied this call: k8s/get_secret is not on this agent's allowlist"}`, false},
		{"observe mode forwards", "watcher", "", callBody("get_secret"), 200, `"upstream":true`, true},
		{"batch", "sre", "", "[" + callBody("get_logs") + "]", 400, "batches", false},
		{"not JSON-RPC", "sre", "", `{"hello":1}`, 400, "not a JSON-RPC request", false},
		{"trailing data", "sre", "", callBody("get_logs") + `{}`, 400, "trailing data", false},
		{"arguments not an object", "sre", "", `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_logs","arguments":[1]}}`, 400, "arguments is not an object", false},
		// AEG-32: keys that differ only in case. The gateway used to read the
		// last one case-insensitively while the server read the exact key.
		{"method shadowed", "sre", "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_secret","arguments":{}},"Method":"ping"}`, 400, "differing only in case", false},
		{"tool name shadowed", "sre", "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_secret","arguments":{},"Name":"get_logs"}}`, 400, "differing only in case", false},
		{"arguments shadowed", "sre", "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_logs","arguments":{"namespace":"kube-system"},"Arguments":{"namespace":"prod-sim"}}}`, 400, "differing only in case", false},
		{"argument key shadowed", "sre", "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_logs","arguments":{"namespace":"a","NAMESPACE":"b"}}}`, 400, "differing only in case", false},
		{"Kelvin sign fold", "sre", "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_logs","arguments":{"kind":"Pod","Kind":"Secret"}}}`, 400, "differing only in case", false},
		{"case variant only", "sre", "", `{"jsonrpc":"2.0","id":1,"Method":"tools/call","params":{"name":"get_secret"}}`, 400, "no method", false},
		{"tool name in another case only", "sre", "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"Name":"get_secret"}}`, 200, "is not on this agent's allowlist", false},
		{"ungoverned method", "sre", "", `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`, 200, "resources/list is not allowed", false},
		{"tools/list filtered", "sre", "", listBody, 200, "data: {\"id\":1,\"jsonrpc\":\"2.0\",\"result\":{\"tools\":[{\"name\":\"get_logs\"}]}}\r\n", true},
		{"tools/list unfiltered in observe", "watcher", "", listBody, 200, "get_secret", true},
		// AEG-3: a list the filter can't parse fails closed instead of passing unfiltered.
		{"tools/list split over data lines", "sre", "", `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`, 502, "", true},
		{"tools/list case-variant tool name", "sre", "", `{"jsonrpc":"2.0","id":4,"method":"tools/list"}`, 502, "", true},

		// User tokens from the identity provider (agent and user must both allow).
		{"user with permission", "sre", alice, callBody("scale_deployment"), 200, `"upstream":true`, true},
		{"user without permission", "sre", bob, callBody("scale_deployment"), 200, "k8s/scale_deployment needs a user in ops (acting for: bob)", false},
		{"no user, tool needs one", "sre", "", callBody("scale_deployment"), 200, "needs a user in ops (acting for: nobody)", false},
		{"agent requires a user", "deputy", "", callBody("get_logs"), 200, "only acts for a signed-in user", false},
		{"agent with its user", "deputy", alice, callBody("get_logs"), 200, `"upstream":true`, true},
		{"token issued to another client", "sre", chat, callBody("get_logs"), 403, `issued to "chat-app"`, false},
		{"agent not bound to the provider", "watcher", alice, callBody("get_logs"), 403, "not to this agent", false},
		{"expired", "sre", tok(map[string]any{"exp": time.Now().Add(-time.Hour)}), callBody("get_logs"), 401, "user token rejected", false},
		{"no exp", "sre", tok(map[string]any{"exp": nil}), callBody("get_logs"), 401, "user token rejected", false},
		{"wrong audience", "sre", tok(map[string]any{"aud": []string{"other"}}), callBody("get_logs"), 401, "user token rejected", false},
		{"unknown issuer", "sre", tok(map[string]any{"iss": "https://evil.test"}), callBody("get_logs"), 401, "unknown issuer", false},
		{"forged signature", "sre", idp.mint(t, otherKey, rs, "alice", []string{"ops"}, nil), callBody("scale_deployment"), 401, "user token rejected", false},
		{"HMAC token", "sre", idp.mint(t, nil, jwa.HS256(), "alice", []string{"ops"}, nil), callBody("get_logs"), 401, "not allowed", false},
		{"not a JWT", "sre", "garbage", callBody("get_logs"), 401, "not a JWT", false},
		{"huge user token", "sre", strings.Repeat("x", maxToken+1), callBody("get_logs"), 401, "token is larger than", false},
	} {
		before := hits.Load()
		logs.reset()
		resp, body := post(c.workload, c.user, "/k8s/mcp", c.body)
		answer := body
		if c.status == 401 { // the reason is for the log only: it can name internal addresses
			if body != "aegis: unauthenticated\n" && body != "aegis: user token rejected\n" {
				t.Errorf("%s: the caller was told more than it should be: %q", c.name, body)
			}
			answer = logs.String()
		}
		if resp.StatusCode != c.status || !strings.Contains(answer, c.want) {
			t.Errorf("%s: got %d %q, want %d containing %q", c.name, resp.StatusCode, answer, c.status, c.want)
		}
		if want := map[string]string{bob: "user=bob", chat: "user=alice"}[c.user]; !strings.Contains(logs.String(), want) {
			t.Errorf("%s: the decision log lacks %q: %s", c.name, want, logs.String())
		}
		if reached := hits.Load() > before; reached != c.upstream {
			t.Errorf("%s: upstream reached = %v, want %v", c.name, reached, c.upstream)
		}
		if strings.Contains(body, "get_secret") && c.workload == "sre" && resp.StatusCode == 200 && !strings.Contains(body, "error") {
			t.Errorf("%s: a hidden tool reached the agent: %s", c.name, body)
		}
	}

	// The upstream receives the message as checked: re-encoded, numbers intact.
	post("sre", "", "/k8s/mcp", `{"jsonrpc":"2.0","id":9007199254740993,"method":"tools/call","params":{"name":"get_logs","arguments":{"tail":3}}}`)
	if want := `{"id":9007199254740993,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"tail":3},"name":"get_logs"}}`; got.Load() != want {
		t.Errorf("forwarded %q, want %q", got.Load(), want)
	}

	// The model endpoint needs an identity too.
	for workload, status := range map[string]int{"": 401, "forged": 401, "stranger": 403, "sre": 200} {
		before := hits.Load()
		if r, body := post(workload, "", "/llm/api/chat", `{}`); r.StatusCode != status || (hits.Load() > before) != (status == 200) {
			t.Errorf("llm as %q: got %d %q, want %d", workload, r.StatusCode, body, status)
		}
	}

	// Only POST carries JSON-RPC; GET and DELETE pass only without a body.
	for _, c := range []struct {
		method, body string
		status       int
	}{
		{http.MethodPut, callBody("get_secret"), 405},
		{http.MethodPatch, callBody("get_secret"), 405},
		{"post", callBody("get_secret"), 405},
		{http.MethodGet, callBody("get_secret"), 400},
		{http.MethodDelete, callBody("get_secret"), 400},
		{http.MethodDelete, "", 200},
	} {
		before := hits.Load()
		req, _ := http.NewRequest(c.method, gw.URL+"/k8s/mcp", strings.NewReader(c.body))
		req.Header.Set(workloadHeader, "sre")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.status || (hits.Load() > before) != (c.status == 200) {
			t.Errorf("%s with body %v: got %d (upstream reached %v), want %d", c.method, c.body != "", resp.StatusCode, hits.Load() > before, c.status)
		}
	}

	// SSE streaming: the first event must arrive while the upstream holds the stream open.
	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/k8s/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"ping"}`))
	req.Header.Set(workloadHeader, "sre")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	first := make(chan string, 1)
	go func() {
		buf := make([]byte, len("data: first\n\n"))
		io.ReadFull(resp.Body, buf)
		first <- string(buf)
	}()
	select {
	case got := <-first:
		if got != "data: first\n\n" {
			t.Errorf("first event %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Error("SSE event not flushed through gateway")
	}
	close(release)
	resp.Body.Close()

	// Only each server's one endpoint exists; oversized bodies are refused.
	for _, path := range []string{"/nope/mcp", "/k8s/admin", "/k8s/mcp/x", "/k8s/"} {
		if r, _ := post("sre", "", path, "{}"); r.StatusCode != 404 {
			t.Errorf("%s: got %d, want 404", path, r.StatusCode)
		}
	}
	if r, _ := post("sre", "", "/k8s/mcp", strings.Repeat("x", maxBody+1)); r.StatusCode != 413 {
		t.Errorf("oversized body: got %d", r.StatusCode)
	}
	for _, bad := range []string{"ftp://x/mcp", "http://x", "http://x/", "http://x/mcp/"} {
		if _, err := endpoint("k8s", bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// TestRegoPolicies runs deploy/policy/*_test.rego against the real aegis.yaml (same as `opa test`).
func TestRegoPolicies(t *testing.T) {
	modules, store, err := tester.Load([]string{"../../deploy/policy"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	results, err := tester.NewRunner().SetStore(store).Run(context.Background(), modules)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for r := range results {
		n++
		if r.Fail || r.Error != nil {
			t.Errorf("%s: fail=%v err=%v", r.Name, r.Fail, r.Error)
		}
	}
	if n == 0 {
		t.Fatal("no Rego tests ran")
	}
}

// logBuffer collects the gateway's log. The gateway writes it from its own goroutines.
type logBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (l *logBuffer) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.b.Reset()
}
