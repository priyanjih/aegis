package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

const saDir = "/var/run/secrets/kubernetes.io/serviceaccount/"

// tokenReviewer turns a bearer token into a Kubernetes identity
// ("system:serviceaccount:<ns>:<name>") by asking the API server (TokenReview).
// Aegis consumes identity; it never issues it.
type tokenReviewer struct {
	url, audience string
	inCluster     bool // send the gateway's own SA token; never to an overridden api_server
	client        *http.Client

	mu    sync.Mutex
	cache map[[32]byte]cachedID
}

type cachedID struct {
	agent string
	exp   time.Time
}

func newTokenReviewer(apiServer, audience string) (*tokenReviewer, error) {
	t := &tokenReviewer{url: apiServer, audience: audience, client: &http.Client{Timeout: 5 * time.Second},
		cache: map[[32]byte]cachedID{}}
	if apiServer != "" {
		return t, nil
	}
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" {
		return nil, errors.New("not running in a cluster and identity.api_server is unset")
	}
	ca, err := os.ReadFile(saDir + "ca.crt")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	t.url, t.inCluster = "https://"+net.JoinHostPort(host, port), true
	t.client.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	return t, nil
}

func (t *tokenReviewer) identify(ctx context.Context, token string) (string, error) {
	if token == "" {
		return "", errors.New("no " + workloadHeader + " header")
	}
	key := sha256.Sum256([]byte(token))
	t.mu.Lock()
	c, ok := t.cache[key]
	t.mu.Unlock()
	if ok && time.Now().Before(c.exp) {
		return c.agent, nil
	}

	body, _ := json.Marshal(map[string]any{
		"apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview",
		"spec": map[string]any{"token": token, "audiences": []string{t.audience}},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.url+"/apis/authentication.k8s.io/v1/tokenreviews", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if t.inCluster { // re-read each time: the kubelet rotates this token
		own, err := os.ReadFile(saDir + "token")
		if err != nil {
			return "", err
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(own)))
	}
	resp, err := t.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("tokenreview: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("tokenreview: HTTP %d", resp.StatusCode)
	}
	var tr struct {
		Status struct {
			Authenticated bool     `json:"authenticated"`
			Audiences     []string `json:"audiences"`
			Error         string   `json:"error"`
			User          struct {
				Username string `json:"username"`
			} `json:"user"`
		} `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil {
		return "", fmt.Errorf("tokenreview: %w", err)
	}
	s := tr.Status
	if !s.Authenticated || !slices.Contains(s.Audiences, t.audience) || s.User.Username == "" {
		return "", fmt.Errorf("token rejected %s", s.Error)
	}

	// ponytail: 60s positive cache, wiped when it grows past 10k entries. A deleted
	// pod's token keeps working for up to 60s; shorten the TTL if that matters.
	t.mu.Lock()
	if len(t.cache) > 10000 {
		clear(t.cache)
	}
	t.cache[key] = cachedID{s.User.Username, time.Now().Add(time.Minute)}
	t.mu.Unlock()
	return s.User.Username, nil
}

func bearer(r *http.Request) string {
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return strings.TrimSpace(tok)
}
