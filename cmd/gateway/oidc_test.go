package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

const testIssuer = "https://idp.test"

// testIdP is a fake OIDC provider: a signing key, its JWKS over HTTP, and a token minter.
type testIdP struct {
	key     jwk.Key
	jwks    *httptest.Server
	fetches atomic.Int32
	serve   atomic.Value // func(http.ResponseWriter): what the JWKS endpoint answers
}

func newTestIdP(t *testing.T) *testIdP {
	t.Helper()
	p := &testIdP{key: newKey("k1")}
	p.serve.Store(serveKeys(p.key))
	p.jwks = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		p.fetches.Add(1)
		p.serve.Load().(func(http.ResponseWriter))(w)
	}))
	t.Cleanup(p.jwks.Close)
	return p
}

func newKey(kid string) jwk.Key {
	key := must(jwk.Import(must(rsa.GenerateKey(rand.Reader, 2048))))
	key.Set(jwk.KeyIDKey, kid)
	return key
}

// serveKeys answers with a JWKS holding the public half of each key.
func serveKeys(keys ...jwk.Key) func(http.ResponseWriter) {
	set := jwk.NewSet()
	for _, k := range keys {
		set.AddKey(must(k.PublicKey()))
	}
	return func(w http.ResponseWriter) { json.NewEncoder(w).Encode(set) }
}

// mint signs a token for user u, with overrides applied to the default claims (nil deletes one).
// A nil signer signs with a shared HMAC secret, which must never be accepted.
func (p *testIdP) mint(t *testing.T, signer jwk.Key, alg jwa.SignatureAlgorithm, u string, groups []string, over map[string]any) string {
	t.Helper()
	claims := map[string]any{"iss": testIssuer, "aud": []string{"aegis"}, "exp": time.Now().Add(5 * time.Minute),
		"preferred_username": u, "azp": "sre-agent", "groups": groups}
	for k, v := range over {
		claims[k] = v
	}
	tok := jwt.New()
	for k, v := range claims {
		if v != nil {
			tok.Set(k, v)
		}
	}
	var key any = signer
	if signer == nil {
		key = []byte("shared-secret")
	}
	return string(must(jwt.Sign(tok, jwt.WithKey(alg, key))))
}

// signedBy mints a valid token for alice, signed by key.
func (p *testIdP) signedBy(t *testing.T, key jwk.Key) string {
	return p.mint(t, key, jwa.RS256(), "alice", []string{"ops"}, nil)
}

// verifier returns an oidc that trusts p, reading claims through the given mapping.
func (p *testIdP) verifier(t *testing.T, user, agent, permissions string) (*oidc, *issuer) {
	t.Helper()
	c := issuerConfig{Issuer: testIssuer, JWKSURI: p.jwks.URL + "/certs", Audience: "aegis"}
	c.Claims.User, c.Claims.Agent, c.Claims.Permissions = user, agent, permissions
	o := must(newOIDC([]issuerConfig{c}))
	return o, o.issuers[testIssuer]
}

// age makes the cached keys and the last fetch d older.
func (is *issuer) age(d time.Duration) {
	is.mu.Lock()
	defer is.mu.Unlock()
	is.fetched, is.tried = is.fetched.Add(-d), is.tried.Add(-d)
}

func accepts(t *testing.T, o *oidc, what, token string) {
	t.Helper()
	if _, err := o.verify(context.Background(), token); err != nil {
		t.Errorf("%s: refused: %v", what, err)
	}
}

func rejects(t *testing.T, o *oidc, what, token, want string) {
	t.Helper()
	if _, err := o.verify(context.Background(), token); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: got error %v, want one containing %q", what, err, want)
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timed out waiting: " + what)
		}
	}
}

// The provider adds a key: its first token triggers one refetch, and made-up
// kids can't cause more than one fetch per refetchGap.
func TestJWKSRotationAndRateLimit(t *testing.T) {
	p := newTestIdP(t)
	o, is := p.verifier(t, "preferred_username", "azp", "groups")
	accepts(t, o, "first token", p.signedBy(t, p.key))
	accepts(t, o, "second token", p.signedBy(t, p.key))
	if n := p.fetches.Load(); n != 1 {
		t.Errorf("%d fetches for a cached key, want 1", n)
	}

	k2 := newKey("k2")
	p.serve.Store(serveKeys(p.key, k2))
	for range 5 {
		rejects(t, o, "unknown kid inside the gap", p.signedBy(t, k2), `unknown key "k2"`)
	}
	if n := p.fetches.Load(); n != 1 {
		t.Errorf("%d fetches inside the gap, want 1", n)
	}
	is.age(refetchGap)
	accepts(t, o, "rotated key after the gap", p.signedBy(t, k2))
	accepts(t, o, "old key, still published", p.signedBy(t, p.key))
	if n := p.fetches.Load(); n != 2 {
		t.Errorf("%d fetches after rotation, want 2", n)
	}
}

// A caller that hangs up during the fetch must not stop it for everyone else.
func TestJWKSFetchSurvivesCallerHangup(t *testing.T) {
	p := newTestIdP(t)
	o, _ := p.verifier(t, "preferred_username", "azp", "groups")
	started, release := make(chan struct{}), make(chan struct{})
	keys := serveKeys(p.key)
	p.serve.Store(func(w http.ResponseWriter) { close(started); <-release; keys(w) })

	ctx, hangup := context.WithCancel(context.Background())
	gone := make(chan error, 1)
	junk := p.signedBy(t, newKey("made-up"))
	go func() { _, err := o.verify(ctx, junk); gone <- err }()
	<-started
	hangup()
	select {
	case err := <-gone:
		if err == nil {
			t.Error("a token with a made-up kid was accepted")
		}
	case <-time.After(2 * time.Second):
		t.Error("the caller that hung up is still waiting for the provider")
	}
	close(release)
	accepts(t, o, "another caller's token", p.signedBy(t, p.key))
	if n := p.fetches.Load(); n != 1 {
		t.Errorf("%d fetches, want 1 shared by both callers", n)
	}
}

// Requests that need the same fetch share it.
func TestJWKSFetchIsShared(t *testing.T) {
	p := newTestIdP(t)
	o, _ := p.verifier(t, "preferred_username", "azp", "groups")
	release, keys := make(chan struct{}), serveKeys(p.key)
	p.serve.Store(func(w http.ResponseWriter) { <-release; keys(w) })
	good := p.signedBy(t, p.key)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { accepts(t, o, "waiting for the first fetch", good) })
	}
	eventually(t, "the fetch starts", func() bool { return p.fetches.Load() > 0 })
	time.Sleep(100 * time.Millisecond) // time for a second fetch, if there were one
	close(release)
	wg.Wait()
	if n := p.fetches.Load(); n != 1 {
		t.Errorf("%d fetches for 20 waiting requests, want 1", n)
	}
}

// A refetch that goes wrong keeps the keys that worked, and still counts for the rate limit.
func TestJWKSFailedRefetchKeepsKeys(t *testing.T) {
	for name, serve := range map[string]func(http.ResponseWriter){
		"HTML with status 200": func(w http.ResponseWriter) { io.WriteString(w, "<html>maintenance</html>") },
		"empty key set":        func(w http.ResponseWriter) { io.WriteString(w, `{"keys":[]}`) },
		"HTTP 503":             func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) },
		"dropped connection":   func(http.ResponseWriter) { panic(http.ErrAbortHandler) },
	} {
		p := newTestIdP(t)
		o, is := p.verifier(t, "preferred_username", "azp", "groups")
		good, junk := p.signedBy(t, p.key), p.signedBy(t, newKey("made-up"))
		accepts(t, o, name+": before", good)
		p.serve.Store(serve)
		is.age(refetchGap)
		rejects(t, o, name+": made-up kid", junk, "jwks: ")
		n := p.fetches.Load()
		rejects(t, o, name+": made-up kid again", junk, "jwks: ")
		if p.fetches.Load() != n {
			t.Errorf("%s: fetched again inside the gap", name)
		}
		accepts(t, o, name+": after the failed refetch", good)
	}
}

// Nobody with a known key waits for a slow provider: not while it answers someone
// else's refetch, and not when the keys themselves are due for a refresh.
func TestJWKSKnownKeyDoesNotWait(t *testing.T) {
	for _, age := range []time.Duration{refetchGap, keysRefresh} {
		p := newTestIdP(t)
		o, is := p.verifier(t, "preferred_username", "azp", "groups")
		good, junk := p.signedBy(t, p.key), p.signedBy(t, newKey("made-up"))
		accepts(t, o, "before", good)

		started, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
		keys := serveKeys(p.key)
		p.serve.Store(func(w http.ResponseWriter) { close(started); <-release; keys(w) })
		is.age(age)
		go func() { defer close(finished); o.verify(context.Background(), junk) }()
		<-started
		done := make(chan struct{})
		go func() { defer close(done); accepts(t, o, "during a slow refetch", good) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Errorf("keys %v old: a known key waited behind the refetch", age)
		}
		released := time.Now()
		close(release)
		<-finished
		<-done
		is.mu.Lock()
		if is.tried.Before(released) {
			t.Error("the refetch gap started before the fetch ended")
		}
		is.mu.Unlock()
	}
}

// A key the provider revokes stops verifying: after the next refresh when the
// provider is up, and after keysMaxAge at the latest when it isn't.
func TestJWKSRevokedKeyExpires(t *testing.T) {
	p := newTestIdP(t)
	o, is := p.verifier(t, "preferred_username", "azp", "groups")
	old := p.signedBy(t, p.key)
	accepts(t, o, "before revocation", old)
	p.serve.Store(serveKeys(newKey("k2")))
	is.age(keysRefresh)
	accepts(t, o, "starts the background refresh", old)
	eventually(t, "revoked key refused", func() bool {
		_, err := o.verify(context.Background(), old)
		return err != nil
	})

	p = newTestIdP(t)
	o, is = p.verifier(t, "preferred_username", "azp", "groups")
	old = p.signedBy(t, p.key)
	accepts(t, o, "before the outage", old)
	p.serve.Store(func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) })
	is.age(keysRefresh)
	accepts(t, o, "provider down, keys recent enough", old)
	is.age(keysMaxAge)
	rejects(t, o, "provider down past keysMaxAge", old, "jwks: HTTP 503")
	p.serve.Store(serveKeys(p.key))
	is.age(refetchGap)
	accepts(t, o, "provider back", old)
}

func TestTokenClaims(t *testing.T) {
	p := newTestIdP(t)
	rs := jwa.RS256()
	for _, c := range []struct {
		name, user, agent, permissions string
		claims                         map[string]any
		want                           user
	}{
		{"plain token exchange", "preferred_username", "azp", "groups", nil,
			user{"alice", "sre-agent", []string{"ops"}}},
		{"delegation with nested roles", "sub", "act.sub", "realm_access.roles", map[string]any{
			"sub": "u1", "act": map[string]any{"sub": "agent-7", "act": map[string]any{"sub": "chat-app"}},
			"realm_access": map[string]any{"roles": []string{"ops", "dev"}}},
			user{"u1", "agent-7", []string{"ops", "dev"}}},
		{"space-separated scope", "preferred_username", "azp", "scope", map[string]any{"scope": "openid  ops dev"},
			user{"alice", "sre-agent", []string{"openid", "ops", "dev"}}},
		// A provider may send one group as a string. It is one group, whatever it contains.
		{"single group as a string", "preferred_username", "azp", "groups", map[string]any{"groups": "former ops"},
			user{"alice", "sre-agent", []string{"former ops"}}},
		{"nested scp", "preferred_username", "azp", "ext.scp", map[string]any{"ext": map[string]any{"scp": "ops dev"}},
			user{"alice", "sre-agent", []string{"ops", "dev"}}},
		{"no permissions claim", "preferred_username", "azp", "roles", nil, user{"alice", "sre-agent", []string{}}},
		{"dotted path through a string", "preferred_username", "azp", "azp.roles", nil, user{"alice", "sre-agent", []string{}}},
	} {
		o, _ := p.verifier(t, c.user, c.agent, c.permissions)
		u, err := o.verify(context.Background(), p.mint(t, p.key, rs, "alice", []string{"ops"}, c.claims))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
		} else if u.ID != c.want.ID || u.Agent != c.want.Agent || !slices.Equal(u.Permissions, c.want.Permissions) {
			t.Errorf("%s: got %+v, want %+v", c.name, *u, c.want)
		}
	}

	o, _ := p.verifier(t, "preferred_username", "azp", "groups")
	rejects(t, o, "no agent claim", p.mint(t, p.key, rs, "alice", nil, map[string]any{"azp": nil}), "token lacks")
	rejects(t, o, "nbf in the future", p.mint(t, p.key, rs, "alice", nil, map[string]any{"nbf": time.Now().Add(2 * time.Minute)}), "nbf")
	accepts(t, o, "nbf within the clock skew", p.mint(t, p.key, rs, "alice", nil, map[string]any{"nbf": time.Now().Add(10 * time.Second)}))
}

// What else a provider may publish next to the key that signed the token.
func TestJWKSOtherKeys(t *testing.T) {
	p := newTestIdP(t)
	enc := newKey("enc1")
	encToken := p.signedBy(t, enc) // before use=enc, which would stop the signer
	enc.Set(jwk.KeyUsageKey, "enc")
	twin := newKey("k1") // same kid as the signing key, but for encryption
	twin.Set(jwk.KeyUsageKey, "enc")
	p.serve.Store(serveKeys(twin, enc, p.key))
	o, _ := p.verifier(t, "preferred_username", "azp", "groups")
	accepts(t, o, "signing key behind an encryption key with its kid", p.signedBy(t, p.key))
	rejects(t, o, "encryption key", encToken, `unknown key "enc1"`)

	good := string(must(json.Marshal(must(p.key.PublicKey()))))
	for _, other := range []string{`{"kty":"AKP","alg":"ML-DSA-65","kid":"pq","pub":"AAAA"}`, `{"kid":"no-kty"}`,
		`{"kty":"EC","crv":"BP-256","kid":"bp","x":"AAAA","y":"AAAA"}`} {
		p.serve.Store(func(w http.ResponseWriter) { io.WriteString(w, `{"keys":[`+other+`,`+good+`]}`) })
		o, _ := p.verifier(t, "preferred_username", "azp", "groups")
		accepts(t, o, "next to "+other, p.signedBy(t, p.key))
	}
}

func TestAlgorithmsAndIssuers(t *testing.T) {
	p := newTestIdP(t)
	ec := must(jwk.Import(must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))))
	ec.Set(jwk.KeyIDKey, "ec1")
	p.serve.Store(serveKeys(p.key, ec))
	o, is := p.verifier(t, "preferred_username", "azp", "groups")
	accepts(t, o, "PS256", p.mint(t, p.key, jwa.PS256(), "alice", nil, nil))
	accepts(t, o, "ES256", p.mint(t, ec, jwa.ES256(), "alice", nil, nil))
	rejects(t, o, "RS512", p.mint(t, p.key, jwa.RS512(), "alice", nil, nil), "not allowed")
	if _, err := newOIDC([]issuerConfig{is.cfg, is.cfg}); err == nil {
		t.Error("the same issuer was accepted twice")
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
