package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"golang.org/x/sync/singleflight"
)

// issuerConfig is one OIDC provider whose access tokens say which user an agent
// acts for. Aegis only verifies them; logins, consent and token exchange stay
// with the provider. The claim mapping is what makes providers interchangeable:
// RFC 8693 delegation names the agent in act.sub, plain token exchange in azp.
type issuerConfig struct {
	Issuer   string       `yaml:"issuer"`   // must equal the token's iss
	JWKSURI  string       `yaml:"jwks_uri"` // the provider's signing keys
	Audience string       `yaml:"audience"` // must be in the token's aud
	Claims   claimsConfig `yaml:"claims"`
}

type claimsConfig struct {
	User        string `yaml:"user"`        // e.g. sub, preferred_username
	Agent       string `yaml:"agent"`       // e.g. azp, act.sub
	Permissions string `yaml:"permissions"` // e.g. groups, realm_access.roles, scope
}

// user is who an agent is acting for, as policy input: data.aegis sees it as input.user.
type user struct {
	ID          string   `json:"id"`
	Agent       string   `json:"agent"` // the agent as the provider knows it
	Permissions []string `json:"permissions"`
}

// Asymmetric algorithms only: never none, never HS* (a public key used as an HMAC secret).
var allowedAlgs = map[string]jwa.SignatureAlgorithm{"RS256": jwa.RS256(), "PS256": jwa.PS256(), "ES256": jwa.ES256()}

// How long a fetched JWKS is used. A key the provider revokes stops verifying
// within keysMaxAge, even if the provider can't be reached.
const (
	keysRefresh = 5 * time.Minute  // older keys still verify while a refetch runs
	keysMaxAge  = 15 * time.Minute // older keys verify nothing
	refetchGap  = 10 * time.Second // between fetches, so made-up kids can't hammer the provider
)

// maxToken caps a user token before anything in it is decoded: the agent can
// send any bytes, and decoded JSON takes many times its size in memory.
const maxToken = 16 << 10

type oidc struct {
	issuers map[string]*issuer // by iss
}

type issuer struct {
	cfg    issuerConfig
	client *http.Client
	flight singleflight.Group // one JWKS fetch at a time, shared by every request waiting for it

	mu       sync.Mutex // guards the fields below; never held across a fetch
	keys     jwk.Set    // the last good set
	fetched  time.Time  // when keys arrived
	tried    time.Time  // when the last fetch ended, good or not
	fetchErr error      // how it ended
}

func newOIDC(cfgs []issuerConfig) (*oidc, error) {
	o := &oidc{issuers: map[string]*issuer{}}
	for _, c := range cfgs {
		if c.Issuer == "" || c.Audience == "" || c.Claims.User == "" || c.Claims.Agent == "" || c.Claims.Permissions == "" {
			return nil, fmt.Errorf("issuer %q: issuer, audience and claims.{user,agent,permissions} are required", c.Issuer)
		}
		if _, err := endpoint("jwks_uri", c.JWKSURI); err != nil {
			return nil, err
		}
		if o.issuers[c.Issuer] != nil {
			return nil, fmt.Errorf("issuer %q is listed twice", c.Issuer)
		}
		o.issuers[c.Issuer] = &issuer{cfg: c, client: &http.Client{Timeout: 5 * time.Second}}
	}
	return o, nil
}

// verify checks a provider token and maps its claims. Any failure is an error,
// and the caller refuses the request.
func (o *oidc) verify(ctx context.Context, raw string) (*user, error) {
	if len(raw) > maxToken {
		return nil, fmt.Errorf("token is larger than %d bytes", maxToken)
	}
	// Unverified peek, only to choose the issuer and key. Nothing from it is
	// trusted until the signature over these same bytes checks out below.
	var hdr struct{ Alg, Kid string }
	var claims map[string]any
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || decodeSegment(parts[0], &hdr) != nil || decodeSegment(parts[1], &claims) != nil {
		return nil, errors.New("not a JWT")
	}
	iss, _ := claims["iss"].(string)
	is, ok := o.issuers[iss]
	if !ok {
		return nil, fmt.Errorf("unknown issuer %q", iss)
	}
	alg, ok := allowedAlgs[hdr.Alg]
	if !ok {
		return nil, fmt.Errorf("algorithm %q not allowed", hdr.Alg)
	}
	key, err := is.key(ctx, hdr.Kid)
	if err != nil {
		return nil, err
	}
	if _, err := jwt.ParseString(raw, jwt.WithKey(alg, key), jwt.WithIssuer(is.cfg.Issuer),
		jwt.WithAudience(is.cfg.Audience), jwt.WithRequiredClaim("exp"), jwt.WithAcceptableSkew(30*time.Second)); err != nil {
		return nil, err
	}

	c := is.cfg.Claims
	u := &user{Permissions: []string{}}
	u.ID, _ = claim(claims, c.User).(string)
	u.Agent, _ = claim(claims, c.Agent).(string)
	switch p := claim(claims, c.Permissions).(type) {
	case string:
		// Only an OAuth scope is a space-separated list. A provider may send a
		// single group as a string, and "former ops" must not grant "ops".
		if name := c.Permissions[strings.LastIndex(c.Permissions, ".")+1:]; name == "scope" || name == "scp" {
			u.Permissions = strings.Fields(p)
		} else {
			u.Permissions = append(u.Permissions, p)
		}
	case []any:
		for _, v := range p {
			if s, ok := v.(string); ok {
				u.Permissions = append(u.Permissions, s)
			}
		}
	}
	if u.ID == "" || u.Agent == "" {
		return nil, fmt.Errorf("token lacks %s or %s", c.User, c.Agent)
	}
	return u, nil
}

// key returns the signing key with this kid. It refetches the JWKS when the kid
// is unknown (first use, or the provider rotated keys) or the keys are getting old.
func (is *issuer) key(ctx context.Context, kid string) (jwk.Key, error) {
	if kid == "" {
		return nil, errors.New("token has no kid")
	}
	k, age := is.cached(kid)
	if k != nil && age < keysRefresh {
		return k, nil
	}
	done := is.refetch()
	if k != nil && age < keysMaxAge {
		return k, nil // the refetch goes on without this request
	}
	select {
	case res := <-done:
		if k, age = is.cached(kid); k != nil && age < keysMaxAge {
			return k, nil
		}
		if res.Err != nil {
			return nil, res.Err
		}
		return nil, fmt.Errorf("unknown key %q", kid)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// cached looks kid up in the last good JWKS (nil if it isn't there) and says how old that set is.
func (is *issuer) cached(kid string) (jwk.Key, time.Duration) {
	is.mu.Lock()
	defer is.mu.Unlock()
	return signingKey(is.keys, kid), time.Since(is.fetched)
}

// refetch replaces the key set, at most once per refetchGap. It never runs on a
// caller's context: one that hangs up must not cancel the fetch for everyone
// else. A failed fetch keeps the old set.
func (is *issuer) refetch() <-chan singleflight.Result {
	return is.flight.DoChan("", func() (any, error) {
		is.mu.Lock()
		recent, err := time.Since(is.tried) < refetchGap, is.fetchErr
		is.mu.Unlock()
		if recent {
			return nil, err
		}
		keys, err := is.fetch()
		is.mu.Lock()
		defer is.mu.Unlock()
		is.tried, is.fetchErr = time.Now(), err
		if err == nil {
			is.keys, is.fetched = keys, is.tried
		}
		return nil, err
	})
}

func (is *issuer) fetch() (jwk.Set, error) {
	resp, err := is.client.Get(is.cfg.JWKSURI) // the client has a timeout
	if err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks: HTTP %d %v", resp.StatusCode, err)
	}
	// Skip keys of a type the library doesn't know (RFC 7517, section 5): one of
	// them must not take the provider's other keys down with it.
	keys, err := jwk.Parse(body, jwk.WithIgnoreParseError(true))
	if err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	if keys.Len() == 0 {
		return nil, errors.New("jwks: no keys")
	}
	return keys, nil
}

// signingKey finds kid in set, skipping keys published for encryption: they never verify a signature.
func signingKey(set jwk.Set, kid string) jwk.Key {
	if set == nil {
		return nil
	}
	for i := range set.Len() {
		k, _ := set.Key(i)
		id, _ := k.KeyID()
		if use, _ := k.KeyUsage(); id == kid && use != "enc" {
			return k
		}
	}
	return nil
}

func decodeSegment(seg string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// claim reads a dotted path such as act.sub or realm_access.roles.
func claim(m map[string]any, path string) any {
	var v any = m
	for _, k := range strings.Split(path, ".") {
		obj, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = obj[k]
	}
	return v
}
