package auth

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/michaelpietzsch/vinyl-mind/internal/keys"
)

const serverFP = "SHA256:If4x36FUomFia/hUBG/SJxt77UtqvkWqWId+9H+XIbk"

func code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func TestSignAndVerify(t *testing.T) {
	for _, alg := range []string{keys.EdDSA, keys.MLDSA87} {
		t.Run(alg, func(t *testing.T) { signAndVerify(t, alg) })
	}
}

func signAndVerify(t *testing.T, alg string) {
	priv, _ := keys.Generate(alg)
	pub := priv.Public()
	pk := pub.Encoded()
	now := time.Unix(1_790_000_000, 0)
	body := []byte(`{"a":1}`)
	h := Sign(priv, serverFP, "put", "/v1/profiles/p?x=1", body, now)

	s, err := Parse(h, now.Add(10*time.Second), 300*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Verify(alg, pk, serverFP, "PUT", "/v1/profiles/p?x=1", body); err != nil {
		t.Fatalf("a correct request must verify: %v", err)
	}
	otherKey, _ := keys.Generate(alg)
	other := otherKey.Public()
	for name, c := range map[string]struct {
		pk, server, method, target string
		body                       []byte
		want                       string
	}{
		"other body":   {pk, serverFP, "PUT", "/v1/profiles/p?x=1", []byte(`{"a":2}`), "bad_signature"},
		"other method": {pk, serverFP, "DELETE", "/v1/profiles/p?x=1", body, "bad_signature"},
		"other path":   {pk, serverFP, "PUT", "/v1/profiles/q?x=1", body, "bad_signature"},
		"other query":  {pk, serverFP, "PUT", "/v1/profiles/p?x=2", body, "bad_signature"},
		"other server": {pk, "SHA256:" + "A" + serverFP[8:], "PUT", "/v1/profiles/p?x=1", body, "bad_signature"},
		"other key":    {other.Encoded(), serverFP, "PUT", "/v1/profiles/p?x=1", body, "bad_signature"},
		"no key":       {"short", serverFP, "PUT", "/v1/profiles/p?x=1", body, "bad_key"},
	} {
		if err := s.Verify(alg, c.pk, c.server, c.method, c.target, c.body); code(err) != c.want {
			t.Errorf("%s: want %s, got %v", name, c.want, err)
		}
	}
}

func TestParseRejects(t *testing.T) {
	priv, _ := keys.Generate(keys.EdDSA)
	now := time.Unix(1_790_000_000, 0)
	good := Sign(priv, serverFP, "GET", "/v1/me", nil, now)
	edit := func(k, v string) http.Header {
		h := good.Clone()
		if v == "" {
			h.Del(k)
		} else {
			h.Set(k, v)
		}
		return h
	}
	cases := map[string]struct {
		h    http.Header
		at   time.Time
		want string
	}{
		"unsigned":        {http.Header{}, now, "unsigned"},
		"missing nonce":   {edit(HNonce, ""), now, "unsigned"},
		"short nonce":     {edit(HNonce, "abc"), now, "malformed_signature"},
		"bad fingerprint": {edit(HKey, "SHA256:xyz"), now, "malformed_signature"},
		"timestamp text":  {edit(HTimestamp, "12ab"), now, "malformed_signature"},
		"leading zero":    {edit(HTimestamp, "0"+good.Get(HTimestamp)), now, "malformed_signature"},
		"bad signature":   {edit(HSignature, "!!"), now, "malformed_signature"},
		"too old":         {good, now.Add(301 * time.Second), "stale"},
		"from the future": {good, now.Add(-301 * time.Second), "stale"},
	}
	for name, c := range cases {
		if _, err := Parse(c.h, c.at, 300*time.Second); code(err) != c.want {
			t.Errorf("%s: want %s, got %v", name, c.want, err)
		}
	}
}

// The algorithm comes from the registration. A signature or key of the other one is worth nothing under it, and the
// message says which protocol version it belongs to.
func TestAlgorithmsDoNotMix(t *testing.T) {
	now := time.Unix(1_790_000_000, 0)
	ed, _ := keys.Generate(keys.EdDSA)
	ml, _ := keys.Generate(keys.MLDSA87)
	for _, c := range []struct {
		signer, claimed *keys.Private
		alg, want       string
	}{
		{ed, ed, keys.MLDSA87, "bad_key"},
		{ml, ml, keys.EdDSA, "bad_key"},
		{ed, ed, "none", "bad_key"},
		{ed, ed, "", "bad_key"},
		{ed, ml, keys.MLDSA87, "bad_signature"},
		{ml, ed, keys.EdDSA, "bad_signature"},
	} {
		s, err := Parse(Sign(c.signer, serverFP, "GET", "/v1/me", nil, now), now, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		s.KeyFP = c.claimed.Fingerprint()
		if err := s.Verify(c.alg, c.claimed.Public().Encoded(), serverFP, "GET", "/v1/me", nil); code(err) != c.want {
			t.Errorf("signed with %s, claimed %s as %q: %v, want %s", c.signer.Alg(), c.claimed.Alg(), c.alg, err, c.want)
		}
	}
	for alg, first := range map[string]string{keys.EdDSA: "vinyl-mind-request-v1", keys.MLDSA87: "vinyl-mind-request-v2"} {
		if m := string(Message(alg, serverFP, "GET", "/v1/me", nil, "1", "n", "k")); !strings.HasPrefix(m, first+"\n") {
			t.Errorf("%s: %q", alg, m)
		}
	}
}
