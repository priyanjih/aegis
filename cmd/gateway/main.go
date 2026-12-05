// Command gateway is the Aegis MCP gateway.
//
// Phase 1: path-routed passthrough proxy. /<server>/... is forwarded to that
// server's upstream with the prefix stripped, and every call is logged as one
// JSON line. Identity and policy enforcement arrive in Phase 2.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"
)

// maxBody caps request bodies. MCP requests are small JSON-RPC messages; the
// gateway buffers each one to inspect it, so it must not accept unbounded input.
const maxBody = 1 << 20

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	upstreams, err := parseUpstreams(os.Getenv("AEGIS_UPSTREAMS"))
	if err != nil {
		log.Error("invalid AEGIS_UPSTREAMS", "err", err)
		os.Exit(1)
	}
	addr := os.Getenv("AEGIS_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	log.Info("aegis gateway starting", "addr", addr, "upstreams", len(upstreams), "mode", "passthrough")
	// No WriteTimeout: MCP responses can be long-lived SSE streams.
	srv := &http.Server{Addr: addr, Handler: newHandler(upstreams, log), ReadHeaderTimeout: 10 * time.Second}
	log.Error("server stopped", "err", srv.ListenAndServe())
	os.Exit(1)
}

// parseUpstreams parses "name=url,name=url".
func parseUpstreams(s string) (map[string]*url.URL, error) {
	out := map[string]*url.URL{}
	for _, pair := range strings.Split(s, ",") {
		name, raw, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if !ok || name == "" || strings.Contains(name, "/") {
			return nil, fmt.Errorf("bad entry %q, want name=url", pair)
		}
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("bad url for %q: %q", name, raw)
		}
		out[name] = u
	}
	return out, nil
}

func newHandler(upstreams map[string]*url.URL, log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })
	for name, target := range upstreams {
		proxy := &httputil.ReverseProxy{
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(target)
				pr.SetXForwarded()
			},
			FlushInterval: -1, // flush every write: MCP responses may be SSE streams
		}
		mux.Handle("/"+name+"/", http.StripPrefix("/"+name, logCalls(name, proxy, log)))
	}
	return mux
}

// rpcCall is the subset of a JSON-RPC request the gateway cares about.
type rpcCall struct {
	Method string `json:"method"`
	Params struct {
		Name string `json:"name"` // tool name for tools/call
	} `json:"params"`
}

func logCalls(server string, next http.Handler, log *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		var call rpcCall
		if r.Method == http.MethodPost {
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
			if err != nil {
				if errors.As(err, new(*http.MaxBytesError)) {
					http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				} else {
					http.Error(w, "bad request body", http.StatusBadRequest)
				}
				return
			}
			// ponytail: batches and non-JSON bodies pass through unlabeled; Phase 2 rejects them.
			_ = json.Unmarshal(body, &call)
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		log.Info("mcp_call", "server", server, "http_method", r.Method, "rpc_method", call.Method,
			"tool", call.Params.Name, "status", rec.status, "ms", time.Since(start).Milliseconds(), "src", r.RemoteAddr)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) { s.status = code; s.ResponseWriter.WriteHeader(code) }

// Unwrap lets http.ResponseController reach the real writer, so SSE flushing works.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }
