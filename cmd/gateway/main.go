// Command gateway is the Aegis MCP gateway: a policy enforcement point for
// agent tool calls.
//
// Every request needs a Kubernetes ServiceAccount token minted for the
// configured audience (checked with TokenReview, sent in Aegis-Workload-Token),
// from an agent listed in aegis.yaml. A request made for a user also carries
// that user's token from an OIDC provider (Authorization: Bearer), verified
// against the provider's JWKS and bound to the agent. Each tools/call is checked
// against the Rego policy, tools/list responses show only the tools the agent
// may call, and every decision is written as one JSON log line.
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
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// The gateway holds each message in memory to inspect it, so these limit what one
// pod or MCP server can make it hold. They work together: they were set by flooding
// a gateway that has the memory limit and GOMEMLIMIT of deploy/gateway.yaml.
const (
	maxBody     = 1 << 20  // bytes in a request, or in a tools/list response
	maxItems    = 10_000   // JSON keys and values in a request or a tools/list response; a normal call has about 20
	maxDepth    = 100      // levels of nesting in one message
	maxNumber   = 100      // characters in one number; comparing one of a million digits takes the policy seconds
	maxName     = 256      // bytes in an id, a method or a tool name, which answers and logs repeat
	maxReason   = 1 << 10  // bytes in one reason for a denial
	maxInFlight = 8        // MCP requests per agent at a time, small notifications aside; more wait their turn
	smallBody   = 1 << 10  // bytes in a request that is read before it waits
	maxHeader   = 32 << 10 // bytes of request headers; a user token may take maxToken of it
	maxConns    = 64       // open connections from one address; more are closed at once
	maxRespHead = 64 << 10 // bytes of response headers from an upstream
)

// workloadHeader carries the agent pod's ServiceAccount token. Authorization is
// left for the user's token from the identity provider, where MCP clients put it.
const workloadHeader = "Aegis-Workload-Token"

// config is aegis.yaml. A word that isn't a field here stops the gateway from starting.
type config struct {
	Identity identityConfig         `yaml:"identity"`
	Servers  map[string]string      `yaml:"servers"`
	LLM      string                 `yaml:"llm"`
	Agents   map[string]agentConfig `yaml:"agents"`
}

type identityConfig struct {
	Audience  string         `yaml:"audience"`
	APIServer string         `yaml:"api_server"`
	Issuers   []issuerConfig `yaml:"issuers"`
}

type agentConfig struct {
	Identity    string                `yaml:"identity"` // as TokenReview names the pod's ServiceAccount
	Mode        string                `yaml:"mode"`
	IdpAgent    string                `yaml:"idp_agent"`    // the provider's agent claim must equal this
	RequireUser yaml.Node             `yaml:"require_user"` // applied by aegis.rego, like the tools
	Tools       map[string]toolConfig `yaml:"tools"`
}

type toolConfig struct {
	UserGroup string               `yaml:"user_group"`
	Args      map[string]yaml.Node `yaml:"args"`
	Optional  map[string]yaml.Node `yaml:"optional"`
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	h, err := setup(context.Background(), cmp.Or(os.Getenv("AEGIS_CONFIG"), "/etc/aegis/aegis.yaml"), log)
	if err != nil {
		log.Error("startup failed", "err", err)
		os.Exit(1)
	}
	l, err := net.Listen("tcp", cmp.Or(os.Getenv("AEGIS_ADDR"), ":8080"))
	if err == nil {
		err = serve(l, h)
	}
	log.Error("server stopped", "err", err)
	os.Exit(1)
}

func serve(l net.Listener, h http.Handler) error {
	// No WriteTimeout: MCP responses can be long-lived SSE streams. IdleTimeout is the
	// time between requests, so it doesn't cut them; idle connections count towards maxConns.
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: maxHeader}
	return srv.Serve(&connLimit{Listener: l, open: map[string]int{}})
}

// connLimit closes a connection from an address that already has maxConns open.
// Each one costs memory before any token is read: thousands of tiny headers take
// about 700 KiB, and Go keeps a refused request's connection for another half second.
// ponytail: counted per address, so agents behind one proxy share the limit. Count
// per agent as well if a proxy is ever put in front.
type connLimit struct {
	net.Listener
	mu   sync.Mutex
	open map[string]int
}

func (l *connLimit) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if !l.add(c.RemoteAddr()) {
			c.Close()
			continue
		}
		return &limitedConn{c.(*net.TCPConn), sync.OnceFunc(func() { l.remove(c.RemoteAddr()) })}, nil
	}
}

func (l *connLimit) add(from net.Addr) bool {
	ip := from.(*net.TCPAddr).IP.String()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open[ip] >= maxConns {
		return false
	}
	l.open[ip]++
	return true
}

func (l *connLimit) remove(from net.Addr) {
	ip := from.(*net.TCPAddr).IP.String()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open[ip]--; l.open[ip] == 0 {
		delete(l.open, ip)
	}
}

// limitedConn embeds the TCP type, not net.Conn, because net/http looks for its CloseWrite.
type limitedConn struct {
	*net.TCPConn
	closed func()
}

func (c *limitedConn) Close() error {
	defer c.closed()
	return c.TCPConn.Close()
}

// setup loads aegis.yaml and the .rego files next to it (tests excluded).
func setup(ctx context.Context, path string, log *slog.Logger) (http.Handler, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg, err := parseConfig(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if cfg.Identity.Audience == "" {
		return nil, errors.New("identity.audience is required")
	}
	pol, err := loadPolicy(ctx, path)
	if err != nil {
		return nil, err
	}
	ids, err := newTokenReviewer(cfg.Identity.APIServer, cfg.Identity.Audience)
	if err != nil {
		return nil, err
	}
	log.Info("aegis gateway starting", "servers", len(cfg.Servers), "agents", len(cfg.Agents),
		"issuers", len(cfg.Identity.Issuers), "policy", pol.version)
	return newHandler(cfg, ids, pol, log)
}

// parseConfig reads aegis.yaml and refuses anything it doesn't understand. The
// policy engine loads the same file on its own, and would take a mistyped word for
// a rule that never applies.
func parseConfig(raw []byte) (*config, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if err := plainYAML(&doc); err != nil {
		return nil, err
	}
	var cfg config
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, err
	}
	if err := dec.Decode(new(yaml.Node)); err != io.EOF {
		return nil, errors.New("more than one YAML document")
	}
	seen := map[string]bool{"": true}
	for name, a := range cfg.Agents {
		if seen[a.Identity] {
			return nil, fmt.Errorf("agent %s: identity %q is empty or used twice", name, a.Identity)
		}
		seen[a.Identity] = true
		if a.Mode != "" && a.Mode != "enforce" && a.Mode != "observe" {
			return nil, fmt.Errorf("agent %s: mode %q, want enforce or observe", name, a.Mode)
		}
		if a.RequireUser.Kind != 0 && a.RequireUser.ShortTag() != "!!bool" { // "no" is text
			return nil, fmt.Errorf("line %d: agent %s: require_user must be true or false", a.RequireUser.Line, name)
		}
		for tool, t := range a.Tools {
			server, rest, _ := strings.Cut(tool, "/")
			if _, ok := cfg.Servers[server]; !ok || rest == "" || strings.Contains(rest, "*") {
				return nil, fmt.Errorf("agent %s: tool %q: want <server>/<tool>, with a server listed under servers and no wildcard", name, tool)
			}
			for _, rules := range []map[string]yaml.Node{t.Args, t.Optional} {
				for arg, rule := range rules {
					if !validRule(&rule) {
						return nil, fmt.Errorf("line %d: agent %s, %s: %s must be a list of allowed values, {min: number, max: number} or any", rule.Line, name, tool, arg)
					}
				}
			}
			for arg := range t.Optional {
				if _, ok := t.Args[arg]; ok {
					return nil, fmt.Errorf("agent %s, %s: %s is under both args and optional", name, tool, arg)
				}
			}
		}
	}
	return &cfg, nil
}

// plainYAML refuses the parts of YAML that this program and the policy engine could
// read differently (keys that aren't text, explicit tags), merge keys, which can hide
// a mistyped word, and keys without a value.
func plainYAML(n *yaml.Node) error {
	if n.Style&yaml.TaggedStyle != 0 {
		return fmt.Errorf("line %d: tags such as %s are not supported", n.Line, n.Tag)
	}
	if n.Kind == yaml.MappingNode {
		for i := 0; i < len(n.Content); i += 2 {
			key, value := n.Content[i], n.Content[i+1]
			if key.ShortTag() != "!!str" {
				return fmt.Errorf("line %d: the key %s must be text (in quotes), and << is not supported", key.Line, key.Value)
			}
			if value.Kind == yaml.ScalarNode && value.ShortTag() == "!!null" {
				return fmt.Errorf("line %d: %s has no value", key.Line, key.Value)
			}
		}
	}
	for _, c := range n.Content {
		if err := plainYAML(c); err != nil {
			return err
		}
	}
	return nil
}

// validRule reports whether n is a rule that aegis.rego can apply to an argument.
func validRule(n *yaml.Node) bool {
	if n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	switch n.Kind {
	case yaml.ScalarNode:
		return n.Value == "any"
	case yaml.SequenceNode:
		return !slices.ContainsFunc(n.Content, func(v *yaml.Node) bool {
			return v.Kind != yaml.ScalarNode || v.ShortTag() == "!!null"
		})
	case yaml.MappingNode:
		var r struct{ Min, Max *float64 }
		return len(n.Content) == 4 && n.Decode(&r) == nil && r.Min != nil && r.Max != nil && *r.Min <= *r.Max
	}
	return false
}

type gateway struct {
	ids      *tokenReviewer
	users    *oidc
	pol      *policy
	names    map[string]string        // registered agent -> its name in the policy
	modes    map[string]string        // registered agent -> enforce | observe
	idpAgent map[string]string        // registered agent -> its identity at the provider
	slots    map[string]chan struct{} // registered agent -> its MCP requests in flight
	log      *slog.Logger
}

func newHandler(cfg *config, ids *tokenReviewer, pol *policy, log *slog.Logger) (http.Handler, error) {
	users, err := newOIDC(cfg.Identity.Issuers)
	if err != nil {
		return nil, err
	}
	g := &gateway{ids: ids, users: users, pol: pol, names: map[string]string{}, modes: map[string]string{}, idpAgent: map[string]string{}, slots: map[string]chan struct{}{}, log: log}
	for name, a := range cfg.Agents {
		agent := a.Identity
		g.names[agent] = name
		g.modes[agent], g.idpAgent[agent] = cmp.Or(a.Mode, "enforce"), a.IdpAgent
		g.slots[agent] = make(chan struct{}, maxInFlight)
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
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxResponseHeaderBytes = maxRespHead // Go's default of 10 MB takes far more once parsed
	return &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.URL.Path, pr.Out.URL.RawPath = target.Path, "" // the endpoint itself, not target+request path
			pr.SetXForwarded()
			// Both tokens are for Aegis; upstreams never see them (and MCP forbids token passthrough).
			pr.Out.Header.Del("Authorization")
			pr.Out.Header.Del(workloadHeader)
			// After a protocol upgrade the proxy copies bytes both ways, past the policy and the log.
			pr.Out.Header.Del("Connection")
			pr.Out.Header.Del("Upgrade")
		},
		FlushInterval:  -1, // flush every write: MCP responses may be SSE streams
		ModifyResponse: modify,
	}
}

// rpcReq is one JSON-RPC request as the gateway checks it and forwards it.
type rpcReq struct {
	id           json.RawMessage
	method, tool string         // tool: tools/call only
	args         map[string]any // tools/call only
	forward      []byte         // the request re-encoded from what was checked
}

// parseRPC reads one JSON-RPC request with exact key matching, the way the
// Python MCP SDK does, and re-encodes it, so the server receives exactly the
// message the policy saw.
func parseRPC(body []byte) (rpcReq, error) {
	msg, err := decodeObject(body)
	if err != nil {
		return rpcReq{}, err
	}
	var req rpcReq
	if req.method, _ = msg["method"].(string); req.method == "" {
		return rpcReq{}, errors.New("no method")
	}
	if id, ok := msg["id"]; ok {
		req.id, _ = encodeJSON(id)
	}
	if req.method == "tools/call" {
		params, _ := msg["params"].(map[string]any)
		req.tool, _ = params["name"].(string)
		var ok bool
		if req.args, ok = params["arguments"].(map[string]any); !ok && params["arguments"] != nil {
			return rpcReq{}, errors.New("arguments is not an object")
		}
	}
	if max(len(req.id), len(req.method), len(req.tool)) > maxName {
		return rpcReq{}, fmt.Errorf("the id, method or tool name is longer than %d bytes", maxName)
	}
	req.forward, err = encodeJSON(msg)
	return req, err
}

// encodeJSON is json.Marshal without HTML escaping, which would make each <, >
// and & six bytes long.
func encodeJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	err := enc.Encode(v)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), err
}

// measure finds the number of keys and values in JSON text, its levels of nesting
// and the length of its longest number,
// without decoding it. In memory, 1 MiB of tiny objects takes about 95 MiB and
// 1 MiB of text about 1 MiB, so the size alone doesn't say what decoding will cost.
// Text that isn't valid JSON may be miscounted, but the decoder refuses it before
// building anything.
func measure(b []byte) (items, depth, longest int) {
	inString, level, number := false, 0, 0
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inString || !isNumeric(c) {
			number = 0
		} else if number++; number > longest {
			longest = number
		}
		switch {
		case c == '\\':
			i++ // only valid inside a string: skip the escaped character
		case c == '"':
			inString = !inString
		case inString:
		case c == ',' || c == ':':
			items++
		case c == '{' || c == '[':
			items++
			level++
			depth = max(depth, level)
		case c == '}' || c == ']':
			level--
		}
	}
	return items, depth, longest
}

func isNumeric(c byte) bool {
	return c >= '0' && c <= '9' || c == '.' || c == '-' || c == '+' || c == 'e' || c == 'E'
}

// decodeObject decodes one JSON object, refusing one that would take too much
// memory (invalid UTF-8 triples in size when decoded), trailing data and any object
// with two keys that differ only in case. Go's encoding/json matches keys
// case-insensitively (last one wins) and Python's exactly, so such a pair lets
// a checker and an MCP server read different values from the same message.
func decodeObject(b []byte) (map[string]any, error) {
	if !utf8.Valid(b) {
		return nil, errors.New("not valid UTF-8")
	}
	items, depth, longest := measure(b)
	if items > maxItems {
		return nil, fmt.Errorf("%d JSON keys and values, more than the limit of %d", items, maxItems)
	}
	if depth > maxDepth {
		return nil, fmt.Errorf("%d levels of nesting, more than the limit of %d", depth, maxDepth)
	}
	if longest > maxNumber {
		return nil, fmt.Errorf("a number of %d characters, more than the limit of %d", longest, maxNumber)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber() // re-encoding must not change numbers (ids, counts)
	var msg map[string]any
	if err := dec.Decode(&msg); err != nil {
		return nil, err
	}
	if msg == nil {
		return nil, errors.New("not an object")
	}
	if dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("trailing data after the JSON object")
	}
	if k := caseDuplicate(msg); k != "" {
		return nil, fmt.Errorf("key %.100q appears twice, differing only in case", k)
	}
	return msg, nil
}

func caseDuplicate(v any) string {
	switch v := v.(type) {
	case map[string]any:
		seen := make(map[string]bool, len(v))
		for k, e := range v {
			fold := strings.ToLower(strings.ToUpper(k)) // also folds the Kelvin sign and long s, as Go does
			if seen[fold] {
				return k
			}
			seen[fold] = true
			if d := caseDuplicate(e); d != "" {
				return d
			}
		}
	case []any:
		for _, e := range v {
			if d := caseDuplicate(e); d != "" {
				return d
			}
		}
	}
	return ""
}

// decision is one line of the decision log: what dashboards and audits read.
type decision struct {
	agent, user, server, method, tool, mode, result string
	args                                            map[string]any
	reasons                                         []string
	status                                          int
}

func (g *gateway) record(r *http.Request, start time.Time, d decision) {
	// ponytail: arguments are logged as sent. Phase 3 redaction rules must cover this log too.
	g.log.Info("decision", "agent", d.agent, "user", d.user, "server", d.server, "method", d.method, "tool", d.tool,
		"args", d.args, "decision", d.result, "reasons", d.reasons, "mode", d.mode, "policy", g.pol.version,
		"status", d.status, "ms", time.Since(start).Milliseconds(), "src", r.RemoteAddr)
}

// authenticate resolves the caller to a registered agent and, when the request
// carries a user token, to the user it acts for. It refuses anything it can't verify.
// The caller learns what was refused; why (which can name internal addresses) is only logged.
func (g *gateway) authenticate(w http.ResponseWriter, r *http.Request, server string, start time.Time) (agent, mode string, u *user, ok bool) {
	var userID string
	refuse := func(status int, reason string, why error) (string, string, *user, bool) {
		logged := reason
		if why != nil {
			logged += ": " + why.Error()
		}
		g.record(r, start, decision{agent: agent, user: userID, server: server, result: "deny", reasons: []string{logged}, status: status})
		http.Error(w, "aegis: "+reason, status)
		return "", "", nil, false
	}
	var err error
	agent, err = g.ids.identify(r.Context(), strings.TrimSpace(r.Header.Get(workloadHeader)))
	if err != nil {
		return refuse(http.StatusUnauthorized, "unauthenticated", err)
	}
	if mode, ok = g.modes[agent]; !ok {
		return refuse(http.StatusForbidden, "agent is not registered", nil)
	}
	if raw := bearer(r); raw != "" {
		if u, err = g.users.verify(r.Context(), raw); err != nil {
			return refuse(http.StatusUnauthorized, "user token rejected", err)
		}
		userID = u.ID
		// The token must have been issued to this workload's agent, not another client.
		if want := g.idpAgent[agent]; want == "" || u.Agent != want {
			return refuse(http.StatusForbidden, fmt.Sprintf("user token was issued to %q, not to this agent", u.Agent), nil)
		}
	}
	return agent, mode, u, true
}

func (g *gateway) mcp(server string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		agent, mode, u, ok := g.authenticate(w, r, server, start)
		if !ok {
			return
		}
		d := decision{agent: agent, server: server, mode: mode, result: "deny", status: 400}
		if u != nil {
			d.user = u.ID
		}
		refuse := func(status int, reason string) {
			d.status, d.reasons = status, []string{reason}
			g.record(r, start, d)
			http.Error(w, "aegis: "+reason, status)
		}
		switch r.Method {
		case http.MethodPost:
		case http.MethodGet, http.MethodDelete: // GET opens a server-to-client stream; DELETE ends a session
			if r.ContentLength != 0 { // a body here would reach the server unchecked
				refuse(http.StatusBadRequest, r.Method+" requests carry no body")
				return
			}
			next.ServeHTTP(w, r)
			return
		default:
			refuse(http.StatusMethodNotAllowed, "method "+r.Method+" is not allowed")
			return
		}
		// A slot is held until the response ends: the message stays in memory for the log line.
		// ponytail: waiting has no time limit, so an agent with maxInFlight stuck calls
		// blocks itself, in all pods that share its ServiceAccount (never other agents). Hanging up on a running call frees its slot. A
		// large request that waits holds its connection even after its caller hangs up,
		// because Go notices that only once the body is read; maxConns bounds those.
		takeSlot := func() bool {
			select {
			case g.slots[agent] <- struct{}{}:
				return true
			case <-r.Context().Done():
				return false
			}
		}
		small := r.ContentLength >= 0 && r.ContentLength <= smallBody
		if !small {
			if !takeSlot() {
				return
			}
			defer func() { <-g.slots[agent] }()
		}
		body, ok := readBody(w, r)
		if !ok {
			return
		}
		if bytes.HasPrefix(bytes.TrimSpace(body), []byte("[")) {
			refuse(http.StatusBadRequest, "JSON-RPC batches are not accepted") // one message, one decision
			return
		}
		msg, err := parseRPC(body)
		if err != nil {
			refuse(http.StatusBadRequest, "not a JSON-RPC request: "+err.Error())
			return
		}
		// A small notification doesn't wait: it may be the one that cancels a running call.
		if small && !strings.HasPrefix(msg.method, "notifications/") {
			if !takeSlot() {
				return
			}
			defer func() { <-g.slots[agent] }()
		}
		r.Body = io.NopCloser(bytes.NewReader(msg.forward))
		r.ContentLength = int64(len(msg.forward))
		d.method, d.status = msg.method, http.StatusOK

		switch {
		case msg.method == "tools/call":
			d.tool, d.args = msg.tool, msg.args
			in := map[string]any{"agent": g.names[agent], "server": server, "tool": d.tool, "args": d.args}
			if u != nil {
				in["user"] = u
			}
			reasons, err := g.pol.check(r.Context(), in)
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
				rpcError(w, msg.id, "aegis denied this call: "+strings.Join(d.reasons, "; "))
				return
			}
			rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
			next.ServeHTTP(rec, r)
			d.status = rec.status
			g.record(r, start, d)
		case msg.method == "tools/list":
			if mode == "enforce" {
				ctx := r.Context()
				keep := func(tool string) bool { return g.pol.allowed(ctx, g.names[agent], server, tool) }
				r = r.WithContext(context.WithValue(ctx, keepKey{}, keep))
			}
			next.ServeHTTP(w, r)
		case passthrough(msg.method):
			next.ServeHTTP(w, r)
		default: // resources, prompts, completions...: not governed yet, so refused
			d.reasons = []string{"method " + msg.method + " is not allowed through Aegis"}
			g.record(r, start, d)
			rpcError(w, msg.id, "aegis denied this call: "+d.reasons[0])
		}
	})
}

// llm guards the model endpoint: identity only, no tool policy.
func (g *gateway) llm(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		agent, _, u, ok := g.authenticate(w, r, "llm", start)
		if !ok {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		userID := ""
		if u != nil {
			userID = u.ID
		}
		g.log.Info("llm_call", "agent", agent, "user", userID, "status", rec.status, "ms", time.Since(start).Milliseconds())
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
	answer, _ := encodeJSON(map[string]any{"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": -32001, "message": message}})
	w.Header().Set("Content-Type", "application/json")
	w.Write(answer)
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
// denied tools out of the model's context. A response it can't parse is an
// error (the client gets a 502): it fails closed, never passes a list unfiltered.
func filterToolsList(resp *http.Response) error {
	keep, ok := resp.Request.Context().Value(keepKey{}).(func(string) bool)
	if !ok {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	resp.Body.Close()
	if err != nil {
		return err
	}
	if len(body) > maxBody {
		return errors.New("tools/list response too large")
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		// One JSON message per data line, as the MCP SDKs send. A message split
		// over several data lines doesn't parse, so it fails closed.
		var out bytes.Buffer
		total := 0                            // the item limit is for the whole response, not for each line
		for line := range bytes.Lines(body) { // not bytes.Split: a slice per line costs 24 bytes for each newline
			payload, data := bytes.CutPrefix(line, []byte("data:"))
			if !data {
				out.Write(line)
				continue
			}
			event := bytes.TrimRight(payload, "\r\n")
			items, _, _ := measure(event)
			if total += items; total > maxItems {
				return fmt.Errorf("tools/list events: more than %d JSON keys and values", maxItems)
			}
			filtered, err := filterTools(event, keep)
			if err != nil {
				return fmt.Errorf("tools/list event: %w", err)
			}
			out.WriteString("data: ")
			out.Write(filtered)
			out.Write(payload[len(event):]) // the line ending
		}
		body = out.Bytes()
	} else if body, err = filterTools(body, keep); err != nil {
		return fmt.Errorf("tools/list response: %w", err)
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return nil
}

// filterTools re-encodes one JSON-RPC message, keeping only the tools the
// agent may call. A message without a tools result (an error, a notification)
// is re-encoded unchanged.
func filterTools(payload []byte, keep func(string) bool) ([]byte, error) {
	msg, err := decodeObject(payload)
	if err != nil {
		return nil, err
	}
	if result, ok := msg["result"].(map[string]any); ok && result["tools"] != nil {
		tools, ok := result["tools"].([]any)
		if !ok {
			return nil, errors.New("tools is not a list")
		}
		kept := []any{}
		for _, t := range tools {
			tool, _ := t.(map[string]any)
			if name, _ := tool["name"].(string); keep(name) {
				kept = append(kept, t)
			}
		}
		result["tools"] = kept
	}
	return encodeJSON(msg)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) { s.status = code; s.ResponseWriter.WriteHeader(code) }

// Unwrap lets http.ResponseController reach the real writer, so SSE flushing works.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }
