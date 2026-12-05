package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestGateway(t *testing.T) {
	seen := make(chan string, 1)
	release := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seen <- r.URL.Path + " " + string(b)
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		<-release // hold the stream open: the first event must reach the client anyway
		io.WriteString(w, "data: second\n\n")
	}))
	defer up.Close()

	ups, err := parseUpstreams("k8s=" + up.URL)
	if err != nil {
		t.Fatal(err)
	}
	gw := httptest.NewServer(newHandler(ups, slog.New(slog.NewTextHandler(io.Discard, nil))))
	defer gw.Close()

	// Routing, prefix stripping, body passthrough, SSE streaming.
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_secret"}}`
	resp, err := http.Post(gw.URL+"/k8s/mcp", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got := <-seen; got != "/mcp "+body {
		t.Fatalf("upstream saw %q", got)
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
			t.Fatalf("first event %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SSE event not flushed through gateway")
	}
	close(release)

	// Unknown server and oversized body are refused.
	if r, _ := http.Post(gw.URL+"/nope/mcp", "application/json", strings.NewReader("{}")); r.StatusCode != 404 {
		t.Fatalf("unknown server: got %d", r.StatusCode)
	}
	big := strings.NewReader(strings.Repeat("x", maxBody+1))
	if r, _ := http.Post(gw.URL+"/k8s/mcp", "application/json", big); r.StatusCode != 413 {
		t.Fatalf("oversized body: got %d", r.StatusCode)
	}

	if _, err := parseUpstreams("k8s=ftp://x"); err == nil {
		t.Fatal("non-http upstream accepted")
	}
}
