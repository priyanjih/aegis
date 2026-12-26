package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"go.yaml.in/yaml/v3"
)

const listBody = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`

func callBody(tool string) string {
	return `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"` + tool + `","arguments":{}}}`
}

// argBody is an allowed call with one argument, given as raw JSON.
func argBody(value string) string { return callArg("x", value) }

func callArg(name, value string) string {
	return `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_logs","arguments":{"` + name + `":` + value + `}}}`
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
			case 5.0:
				io.WriteString(w, `data: {"jsonrpc":"2.0","id":5,"result":{"tools":[],"x":"`+strings.Repeat("x", maxBody)+"\"}}\n\n")
			case 6.0:
				io.WriteString(w, `data: {"jsonrpc":"2.0","id":6,"result":{"tools":[`+strings.Repeat("{},", maxItems/2)+"{}]}}\n\n")
			case 9.0:
				w.Header().Set("X", strings.Repeat("x", 2*maxRespHead))
			case 8.0: // each line is under the limit, all of them together are not
				io.WriteString(w, strings.Repeat(`data: {"jsonrpc":"2.0","id":8,"result":{"tools":[`+strings.Repeat("{},", maxItems/4)+"{}]}}\n\n", 3))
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
agents:
  sre: {identity: "sa:sre", idp_agent: sre-agent, tools: {k8s/get_logs: {optional: {namespace: [prod-sim], x: any, tail: any, text: any}}, k8s/scale_deployment: {user_group: ops}}}
  watcher: {identity: "sa:watcher", mode: observe, tools: {k8s/get_logs: {}}}
  deputy: {identity: "sa:deputy", idp_agent: sre-agent, require_user: true, tools: {k8s/get_logs: {}}}
`, kube.URL, idp.jwks.URL+"/certs", up.URL+"/mcp", up.URL+"/api/chat")
	rego, err := os.ReadFile("../../deploy/policy/aegis.rego")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "aegis.yaml"), []byte(cfg), 0o600)
	os.WriteFile(filepath.Join(dir, "aegis.rego"), rego, 0o600)
	os.WriteFile(filepath.Join(dir, "own.rego"), []byte(`package custom

deny contains "no weekends" if input.args.text == "saturday"

two := 1 if input.args.text == "break the policy"

two := 2 if input.args.text == "break the policy"

deny contains "never" if two == 3
`), 0o600)
	var logs logBuffer
	h, err := setup(context.Background(), filepath.Join(dir, "aegis.yaml"), slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go serve(l, h)
	gwURL := "http://" + l.Addr().String()

	post := func(workload, user, path, body string) (*http.Response, string) {
		req, _ := http.NewRequest(http.MethodPost, gwURL+path, strings.NewReader(body))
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
	manyArgs := `"a0":0`
	for i := 1; i < maxItems/2-10; i++ {
		manyArgs += fmt.Sprintf(`,"a%d":0`, i)
	}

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
		{"long key shadowed", "sre", "", argBody(`{"k` + strings.Repeat("1", 5000) + `":1,"K` + strings.Repeat("1", 5000) + `":2}`), 400, `11" appears twice`, false},
		{"tool name shadowed", "sre", "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_secret","arguments":{},"Name":"get_logs"}}`, 400, "differing only in case", false},
		{"arguments shadowed", "sre", "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_logs","arguments":{"namespace":"kube-system"},"Arguments":{"namespace":"prod-sim"}}}`, 400, "differing only in case", false},
		{"argument key shadowed", "sre", "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_logs","arguments":{"namespace":"a","NAMESPACE":"b"}}}`, 400, "differing only in case", false},
		{"Kelvin sign fold", "sre", "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_logs","arguments":{"kind":"Pod","Kind":"Secret"}}}`, 400, "differing only in case", false},
		{"case variant only", "sre", "", `{"jsonrpc":"2.0","id":1,"Method":"tools/call","params":{"name":"get_secret"}}`, 400, "no method", false},
		{"tool name in another case only", "sre", "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"Name":"get_secret"}}`, 200, "is not on this agent's allowlist", false},
		// AEG-44: input that is small to send but large in memory.
		{"too many values", "sre", "", argBody("[" + strings.Repeat("0,", maxItems) + "0]"), 400, "more than the limit", false},
		{"too many objects", "sre", "", argBody("[" + strings.Repeat("{},", maxItems/2) + "{}]"), 400, "more than the limit", false},
		{"too many keys", "sre", "", argBody("{" + strings.Repeat(`"a":0,`, maxItems/2) + `"b":0}`), 400, "more than the limit", false},
		{"punctuation inside text is not counted", "sre", "", argBody(`"\"` + strings.Repeat(`,:{[`, maxItems) + `\\"`), 200, `"upstream":true`, true},
		{"many values after text", "sre", "", argBody(`["\\",` + strings.Repeat("0,", maxItems) + `0]`), 400, "more than the limit", false},
		{"nested too deeply", "sre", "", argBody(strings.Repeat("[", maxDepth) + strings.Repeat("]", maxDepth)), 400, "levels of nesting", false},
		{"nested, but not too deeply", "watcher", "", argBody(strings.Repeat("[", maxDepth-3) + strings.Repeat("]", maxDepth-3)), 200, `"upstream":true`, true},
		{"lists side by side aren't nested", "watcher", "", argBody("[" + strings.Repeat("[],{},", maxDepth) + "0]"), 200, `"upstream":true`, true},
		{"long id", "sre", "", `{"jsonrpc":"2.0","id":"` + strings.Repeat("x", maxName) + `","method":"resources/list"}`, 400, "longer than", false},
		{"long method", "sre", "", `{"jsonrpc":"2.0","id":7,"method":"` + strings.Repeat("x", maxName+1) + `"}`, 400, "longer than", false},
		{"long tool name", "sre", "", callBody(strings.Repeat("x", maxName+1)), 400, "longer than", false},
		{"text in an answer isn't made longer", "sre", "", `{"jsonrpc":"2.0","id":"<a&b>","method":"<c&d>"}`, 200, `"message":"aegis denied this call: method <c&d> is not allowed through Aegis"},"id":"<a&b>"`, false},
		{"long value in a reason", "sre", "", callArg("namespace", `"`+strings.Repeat("x", 2*maxReason)+`"`), 200, strings.Repeat("x", maxReason-len("namespace=")) + `..."`, false},
		{"many unknown arguments give one short reason", "sre", "", `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_logs","arguments":{` + manyArgs + `}}}`, 200, `"message":"aegis denied this call: the policy for k8s/get_logs has no argument a0, a1, a10, a100, a1000"`, false},
		{"custom rule", "sre", "", callArg("text", `"saturday"`), 200, "aegis denied this call: no weekends", false},
		{"policy error", "sre", "", callArg("text", `"break the policy"`), 200, "aegis denied this call: policy error", false},
		{"policy error in observe", "watcher", "", callArg("text", `"break the policy"`), 200, "aegis denied this call: policy error", false},
		{"longest number", "sre", "", argBody(strings.Repeat("9", maxNumber)), 200, `"upstream":true`, true},
		{"number too long", "sre", "", argBody("[1, " + strings.Repeat("9", maxNumber+1) + "]"), 400, "a number of 101 characters", false},
		{"fraction too long", "sre", "", argBody("-0." + strings.Repeat("0", maxNumber) + "1"), 400, "a number of 104 characters", false},
		{"digits in text", "sre", "", argBody(`"` + strings.Repeat("9", maxNumber+1) + `"`), 200, `"upstream":true`, true},
		{"invalid UTF-8", "sre", "", argBody("\"\xff\""), 400, "not valid UTF-8", false},
		{"large text", "sre", "", argBody(`"` + strings.Repeat("x", maxBody-200) + `"`), 200, `"upstream":true`, true},
		{"tools/list too large", "sre", "", `{"jsonrpc":"2.0","id":5,"method":"tools/list"}`, 502, "", true},
		{"tools/list with too many values", "sre", "", `{"jsonrpc":"2.0","id":6,"method":"tools/list"}`, 502, "", true},
		{"tools/list with too many values in all", "sre", "", `{"jsonrpc":"2.0","id":8,"method":"tools/list"}`, 502, "", true},
		{"response headers too large", "sre", "", `{"jsonrpc":"2.0","id":9,"method":"tools/list"}`, 502, "", true},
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
		if len(body) > 4*maxReason {
			t.Errorf("%s: the answer repeats too much of the request: %d bytes", c.name, len(body))
		}
	}

	// The upstream receives the message as checked: re-encoded, numbers intact, text no longer than it was.
	post("sre", "", "/k8s/mcp", `{"jsonrpc":"2.0","id":9007199254740993,"method":"tools/call","params":{"name":"get_logs","arguments":{"tail":3,"text":"<a&b>"}}}`)
	if want := `{"id":9007199254740993,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"tail":3,"text":"<a&b>"},"name":"get_logs"}}`; got.Load() != want {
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
		req, _ := http.NewRequest(c.method, gwURL+"/k8s/mcp", strings.NewReader(c.body))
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
	req, _ := http.NewRequest(http.MethodPost, gwURL+"/k8s/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"ping"}`))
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

	// That stream holds one of sre's slots. With the rest taken, one more request
	// waits until a slot is free, and other agents don't notice.
	before := hits.Load()
	var pings sync.WaitGroup
	for i := range maxInFlight {
		pings.Go(func() { // half of them small enough to be read before they wait
			body := `{"jsonrpc":"2.0","id":2,"method":"ping"}` + strings.Repeat(" ", i%2*smallBody)
			req, _ := http.NewRequest(http.MethodPost, gwURL+"/k8s/mcp", strings.NewReader(body))
			req.Header.Set(workloadHeader, "sre")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			defer resp.Body.Close()
			if b, _ := io.ReadAll(resp.Body); string(b) != "data: first\n\n" {
				t.Errorf("ping got %d %q", resp.StatusCode, b)
			}
		})
	}
	for end := time.Now().Add(5 * time.Second); hits.Load()-before < maxInFlight-1 && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond) // time for one too many to arrive
	if n := hits.Load() - before; n != maxInFlight-1 {
		t.Errorf("%d more requests from one agent reached the server, want %d", n, maxInFlight-1)
	}
	if r, body := post("watcher", "", "/k8s/mcp", callBody("get_logs")); r.StatusCode != 200 {
		t.Errorf("another agent was held up: %d %q", r.StatusCode, body)
	}
	// A cancel doesn't wait for the call it cancels.
	fresh := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 2 * time.Second}
	send := func(ctx context.Context, body string) int { // on a new connection; 0 = no answer
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, gwURL+"/k8s/mcp", strings.NewReader(body))
		req.Header.Set(workloadHeader, "sre")
		resp, err := fresh.Do(req)
		if err != nil {
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	cancelGets := func(want int) bool { // within 5 s
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			if send(context.Background(), `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2}}`) == want {
				return true
			}
		}
		return false
	}
	if !cancelGets(200) {
		t.Error("a cancel waits while all slots are taken")
	}
	// Waiting requests hold their connections: when the address has maxConns, a new
	// one is closed, until callers that wait hang up.
	ctx, hangUp := context.WithCancel(context.Background())
	defer hangUp()
	var waiting sync.WaitGroup
	for range 2 * maxConns {
		waiting.Go(func() {
			for ; ctx.Err() == nil; time.Sleep(5 * time.Millisecond) {
				if got := send(ctx, `{"jsonrpc":"2.0","id":2,"method":"ping"}`); got != 0 {
					t.Errorf("a request that should wait got %d", got)
				}
			}
		})
	}
	if !cancelGets(0) {
		t.Errorf("one address opened more than %d connections", maxConns)
	}
	hangUp()
	waiting.Wait()
	if !cancelGets(200) {
		t.Error("callers that hung up still hold their connections")
	}
	close(release)
	pings.Wait() // the one that waited got its answer too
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

// Headers are read before any token is checked, so any pod that can reach the gateway can send them.
func TestHeaderLimit(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go serve(l, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	for size, want := range map[int]int{maxToken + 8<<10: 200, 2 * maxHeader: 431} {
		req, _ := http.NewRequest(http.MethodGet, "http://"+l.Addr().String(), nil)
		req.Header.Set("Authorization", strings.Repeat("x", size))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%d bytes of headers: got %d, want %d", size, resp.StatusCode, want)
		}
	}
}

// After a 101 the proxy would copy bytes both ways, so an agent could send any
// tools/call unseen. This server agrees to every upgrade it is asked for.
func TestNoUpgrade(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "" || r.Header.Get("Connection") != "" {
			t.Errorf("the upgrade was forwarded: %v", r.Header)
			w.Header().Set("Connection", "Upgrade")
			w.Header().Set("Upgrade", r.Header.Get("Upgrade"))
			w.WriteHeader(http.StatusSwitchingProtocols)
		}
	}))
	defer up.Close()
	target, _ := url.Parse(up.URL + "/mcp")
	gw := httptest.NewServer(proxyTo(target, nil))
	defer gw.Close()
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		req, _ := http.NewRequest(method, gw.URL, nil)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Errorf("%s with an upgrade: got %d, want a plain 200", method, resp.StatusCode)
		}
	}
}

// One pod that uses up its connections must not take away another's.
func TestConnLimitPerAddress(t *testing.T) {
	l := &connLimit{open: map[string]int{}}
	from := func(ip string, port int) net.Addr { return &net.TCPAddr{IP: net.ParseIP(ip), Port: port} }
	for i := range maxConns {
		l.add(from("10.0.0.1", 1000+i))
	}
	if l.add(from("10.0.0.1", 1)) || !l.add(from("10.0.0.2", 1)) {
		t.Error("the limit isn't counted per address")
	}
	l.remove(from("10.0.0.1", 1000))
	l.remove(from("10.0.0.2", 1))
	if !l.add(from("10.0.0.1", 1)) || len(l.open) != 1 {
		t.Errorf("a closed connection still counts: %v", l.open)
	}
}

// A tools/list response of nothing but newlines must not cost a slice for each one.
func TestToolsListManyLines(t *testing.T) {
	resp := &http.Response{Header: http.Header{"Content-Type": {"text/event-stream"}},
		Request: httptest.NewRequest(http.MethodPost, "/", nil),
		Body:    io.NopCloser(strings.NewReader(strings.Repeat("\n", maxBody)))}
	keep := func(string) bool { return true }
	resp.Request = resp.Request.WithContext(context.WithValue(context.Background(), keepKey{}, keep))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if err := filterToolsList(resp); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	if used := after.TotalAlloc - before.TotalAlloc; used > 16*maxBody {
		t.Errorf("filtering %d newlines allocated %d MiB", maxBody, used>>20)
	}
}

// TestPolicy asks the shipped policy about every call in deploy/policy/aegis_test.yaml.
func TestPolicy(t *testing.T) {
	const dir = "../../deploy/policy/"
	raw, err := os.ReadFile(dir + "aegis.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := parseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	for name, a := range cfg.Agents {
		if a.Mode != "enforce" { // fine for a demo, not for a commit
			t.Errorf("%s ships in mode %q", name, a.Mode)
		}
	}
	pol, err := loadPolicy(context.Background(), dir+"aegis.yaml")
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(dir + "aegis_test.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var cases []struct {
		Agent, Call, Expect, Reason string
		Args                        map[string]any
		Groups                      []string
	}
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if err := dec.Decode(&cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		server, tool, _ := strings.Cut(c.Call, "/")
		in := map[string]any{"agent": cmp.Or(c.Agent, "sre-agent"), "server": server, "tool": tool, "args": c.Args}
		if c.Groups != nil {
			in["user"] = &user{ID: "test", Permissions: c.Groups}
		}
		reasons, err := pol.check(context.Background(), in)
		if err != nil {
			t.Fatal(err)
		}
		why := strings.Join(reasons, "; ")
		switch {
		case c.Expect == "allow" && len(reasons) == 0:
		case c.Expect == "deny" && c.Reason != "" && strings.Contains(why, c.Reason):
		default:
			t.Errorf("%s %v: want %s %s, got reasons [%s]", c.Call, c.Args, c.Expect, c.Reason, why)
		}
	}
	if len(cases) == 0 {
		t.Fatal("no policy tests ran")
	}
}

// TestConfigMistakes: a mistake in aegis.yaml stops the gateway and says where it is.
func TestConfigMistakes(t *testing.T) {
	const good = `servers: {k8s: "http://k8s/mcp"}
agents:
  sre:
    identity: sa:sre
    tools:
      k8s/scale:
        args: {namespace: [prod-sim, 7], replicas: {min: 1, max: 5}, name: any}
        optional: {dry_run: any}
      k8s/logs: {args: {namespace: &ns [prod-sim], from: *ns}}
`
	if _, err := parseConfig([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ old, new, want string }{
		{"args: {namespace: [prod-sim, 7]", "arg: {namespace: [prod-sim, 7]", "line 7: field arg not found"},
		{"identity:", "identiy:", "line 4: field identiy not found"},
		{"servers:", "user_permissions: {}\nservers:", "line 1: field user_permissions not found"},
		{"max: 5", "mx: 5", "line 7: agent sre, k8s/scale: replicas must be"},
		{"max: 5", "max: 5, mx: 6", "replicas must be"},
		{"max: 5", `max: "5"`, "replicas must be"},
		{"min: 1", "min: ", "line 7: min has no value"}, // the policy would read it as no minimum
		{"{min: 1, max: 5}", "{<<: {min: 1, max: 9}, mx: 5}", "<< is not supported"},
		{"dry_run: any", "dry_run: all", "line 8: agent sre, k8s/scale: dry_run must be"},
		{"dry_run: any", "name: any", "name is under both args and optional"},
		{"name: any}", "1: [a], 0x1: any}", "line 7: the key 1 must be text"}, // one key for the policy: the last one wins
		{"name: any}", "name: !!str any}", "tags such as"},
		{"identity: sa:sre", "identity: sa:sre\n    require_user: no", "line 5: agent sre: require_user must be true or false"},
		{"identity: sa:sre", "identity: sa:sre\n    mode: enforced", `mode "enforced", want enforce or observe`},
		{"k8s/scale", "k8s/*", "no wildcard"},
		{"k8s/scale", "k8s/", "no wildcard"},
		{"min: 1", "min: 6", "replicas must be"},
		{"{min: 1, max: 5}", "", "replicas has no value"},
		{"{min: 1, max: 5}", "3", "replicas must be"},
		{"[prod-sim, 7]", "[prod-sim, null]", "namespace must be"},
		{"[prod-sim, 7]", "[[prod-sim]]", "namespace must be"},
		{"name: any}", "name: any, name: any}", "already defined"},
		{"k8s/scale", "k8/scale", `tool "k8/scale": want <server>/<tool>`},
		{"agents:", "---\nagents:", "more than one YAML document"},
		{"identity: sa:sre", "mode: enforce", `identity "" is empty or used twice`},
		{"agents:", "agents:\n  copy: {identity: sa:sre}", `identity "sa:sre" is empty or used twice`},
	} {
		if strings.Count(good, c.old) != 1 {
			t.Fatalf("%q must occur once", c.old)
		}
		_, err := parseConfig([]byte(strings.Replace(good, c.old, c.new, 1)))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q -> %q: got %v, want %q", c.old, c.new, err, c.want)
		}
	}
}

// TestPolicyLoad: what loadPolicy refuses, and that a panic in OPA is a denial.
func TestPolicyLoad(t *testing.T) {
	const shipped = "../../deploy/policy/"
	dir := t.TempDir()
	path := filepath.Join(dir, "aegis.yaml")
	for _, f := range []string{"aegis.yaml", "aegis.rego"} {
		b, err := os.ReadFile(shipped + f)
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, f), b, 0o600)
	}
	scale := func(replicas any) map[string]any {
		return map[string]any{"agent": "sre-agent", "server": "k8s", "tool": "scale_deployment",
			"args": map[string]any{"namespace": "prod-sim", "name": "payments-api", "replicas": replicas}}
	}
	for _, c := range []struct{ own, loadErr, denied string }{
		{"", "", ""},
		{"package custom\n\ndeny contains \"no\" if input.args.replicas == 3", "", "no"},
		{"package custom\n\ndeny contains \"no\" if input.args.replicas == 4", "", ""},
		{"package custom\n\ndeny if input.args.replicas == 3", "data.custom.deny", ""}, // not a set: it would never deny
		{"package aegis\n\nfits(rule, value) if value == 0", "must be in package custom", ""},
		{"package custom.more\n\ndeny if true", "must be in package custom", ""},
		{"package custom\n\ndeny if", "own.rego", ""},
	} {
		os.WriteFile(filepath.Join(dir, "own.rego"), []byte(cmp.Or(c.own, "package custom")), 0o600)
		pol, err := loadPolicy(context.Background(), path)
		if c.loadErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.loadErr) {
				t.Errorf("%q: got %v, want %q", c.own, err, c.loadErr)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		reasons, err := pol.check(context.Background(), scale(json.Number("3")))
		if err != nil || strings.Join(reasons, "; ") != c.denied {
			t.Errorf("%q: got %q %v, want %q", c.own, reasons, err, c.denied)
		}
	}
	os.Remove(filepath.Join(dir, "own.rego"))
	pol, err := loadPolicy(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pol.check(context.Background(), scale(json.Number("0."+strings.Repeat("0", 1_000_050)+"1"))); err == nil {
		t.Error("a number that makes OPA panic must be an error")
	}
	os.Remove(filepath.Join(dir, "aegis.rego"))
	if _, err := loadPolicy(context.Background(), path); err == nil {
		t.Error("loaded a policy without aegis.rego")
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
