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
	"sync/atomic"
	"testing"
	"time"

	"github.com/open-policy-agent/opa/v1/tester"
)

const listBody = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`

func callBody(tool string) string {
	return `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"` + tool + `","arguments":{}}}`
}

func TestGateway(t *testing.T) {
	// Upstream MCP server: tools/list answers as SSE, ping holds an SSE stream
	// open (to prove flushing), everything else gets a JSON result.
	var hits atomic.Int32
	release := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "" {
			t.Error("agent token was forwarded upstream")
		}
		var m rpcMsg
		json.NewDecoder(r.Body).Decode(&m)
		switch m.Method {
		case "tools/list":
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"get_logs\"},{\"name\":\"get_secret\"}]}}\r\n\r\n")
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
		user, ok := map[string]string{"sre": "sa:sre", "watcher": "sa:watcher", "stranger": "sa:stranger"}[tr.Spec.Token]
		json.NewEncoder(w).Encode(map[string]any{"status": map[string]any{
			"authenticated": ok, "audiences": tr.Spec.Audiences, "user": map[string]any{"username": user}}})
	}))
	defer kube.Close()

	dir := t.TempDir()
	cfg := fmt.Sprintf(`identity: {audience: aegis, api_server: %q}
servers: {k8s: %q}
agents:
  "sa:sre": {tools: {k8s: [get_logs]}}
  "sa:watcher": {mode: observe, tools: {k8s: [get_logs]}}
`, kube.URL, up.URL+"/mcp")
	rego, err := os.ReadFile("../../deploy/policy/aegis.rego")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "aegis.yaml"), []byte(cfg), 0o600)
	os.WriteFile(filepath.Join(dir, "aegis.rego"), rego, 0o600)
	h, err := setup(context.Background(), filepath.Join(dir, "aegis.yaml"), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	gw := httptest.NewServer(h)
	defer gw.Close()

	post := func(token, path, body string) (*http.Response, string) {
		req, _ := http.NewRequest(http.MethodPost, gw.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}

	for _, c := range []struct {
		name, token, body string
		status            int
		want              string
		upstream          bool
	}{
		{"no token", "", callBody("get_logs"), 401, "unauthenticated", false},
		{"forged token", "forged", callBody("get_logs"), 401, "unauthenticated", false},
		{"unregistered agent", "stranger", callBody("get_logs"), 403, "not registered", false},
		{"allowed call", "sre", callBody("get_logs"), 200, `"upstream":true`, true},
		{"denied call", "sre", callBody("get_secret"), 200, `"error":{"code":-32001,"message":"aegis denied this call: k8s/get_secret is not on this agent's allowlist"}`, false},
		{"observe mode forwards", "watcher", callBody("get_secret"), 200, `"upstream":true`, true},
		{"batch", "sre", "[" + callBody("get_logs") + "]", 400, "batches", false},
		{"not JSON-RPC", "sre", `{"hello":1}`, 400, "not a JSON-RPC request", false},
		{"ungoverned method", "sre", `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`, 200, "resources/list is not allowed", false},
		{"tools/list filtered", "sre", listBody, 200, "data: {\"id\":1,\"jsonrpc\":\"2.0\",\"result\":{\"tools\":[{\"name\":\"get_logs\"}]}}\r\n", true},
		{"tools/list unfiltered in observe", "watcher", listBody, 200, "get_secret", true},
	} {
		before := hits.Load()
		resp, body := post(c.token, "/k8s/mcp", c.body)
		if resp.StatusCode != c.status || !strings.Contains(body, c.want) {
			t.Errorf("%s: got %d %q, want %d containing %q", c.name, resp.StatusCode, body, c.status, c.want)
		}
		if reached := hits.Load() > before; reached != c.upstream {
			t.Errorf("%s: upstream reached = %v, want %v", c.name, reached, c.upstream)
		}
	}

	// SSE streaming: the first event must arrive while the upstream holds the stream open.
	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/k8s/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"ping"}`))
	req.Header.Set("Authorization", "Bearer sre")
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
		if r, _ := post("sre", path, "{}"); r.StatusCode != 404 {
			t.Errorf("%s: got %d, want 404", path, r.StatusCode)
		}
	}
	if r, _ := post("sre", "/k8s/mcp", strings.Repeat("x", maxBody+1)); r.StatusCode != 413 {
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
