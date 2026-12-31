package binding

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/michaelpietzsch/vinyl-mind/internal/keys"
)

var now = time.Unix(1_790_000_000, 0)

const station = "SHA256:If4x36FUomFia/hUBG/SJxt77UtqvkWqWId+9H+XIbk"

func valid() Payload {
	return Payload{V: 1, InvitationID: 7, Station: station, Account: "AAAAAAAAAAAAAAAAAAAAAA",
		Iat: now.Unix(), Exp: now.Add(72 * time.Hour).Unix()}
}

func setup(alg string) (*keys.Private, map[string]*keys.Public) {
	priv, _ := keys.Generate(alg)
	pub := priv.Public()
	return priv, map[string]*keys.Public{pub.Fingerprint(): pub}
}

func TestVerify(t *testing.T) {
	for _, alg := range []string{keys.EdDSA, keys.MLDSA87} {
		t.Run(alg, func(t *testing.T) { verify(t, alg) })
	}
}

func verify(t *testing.T, alg string) {
	priv, accepted := setup(alg)
	tok, _ := Sign(priv, valid())
	if len(tok) > MaxLength {
		t.Fatalf("a binding has %d characters", len(tok))
	}
	p, err := Verify(tok, accepted, Audience{}, now, 5*time.Minute)
	if err != nil || p.InvitationID != 7 || p.Account != "AAAAAAAAAAAAAAAAAAAAAA" {
		t.Fatalf("valid binding: %+v %v", p, err)
	}
	otherPriv, _ := keys.Generate(alg)
	foreign, _ := Sign(otherPriv, valid())
	parts := strings.Split(tok, ".")
	tampered := valid()
	tampered.InvitationID = 8
	tb, _ := json.Marshal(tampered)
	withField := strings.TrimSuffix(string(mustJSON(valid())), "}") + `,"admin":true}`
	cases := map[string]string{
		"key not accepted":     foreign,
		"changed payload":      parts[0] + "." + keys.Encode(tb) + "." + parts[2],
		"two parts":            parts[0] + "." + parts[1],
		"unknown field":        sign(t, priv, []byte(withField)),
		"expired":              signP(t, priv, func(p *Payload) { p.Iat, p.Exp = now.Add(-80*time.Hour).Unix(), now.Add(-time.Hour).Unix() }),
		"from the future":      signP(t, priv, func(p *Payload) { p.Iat = now.Add(time.Hour).Unix() }),
		"valid too long":       signP(t, priv, func(p *Payload) { p.Exp = now.Add(8 * 24 * time.Hour).Unix() }),
		"wrong version":        signP(t, priv, func(p *Payload) { p.V = 2 }),
		"no invitation":        signP(t, priv, func(p *Payload) { p.InvitationID = 0 }),
		"station not a fp":     signP(t, priv, func(p *Payload) { p.Station = "station-1" }),
		"account with symbols": signP(t, priv, func(p *Payload) { p.Account = "acc'; DROP TABLE stations;--" }),
		"too long":             strings.Repeat("a", MaxLength+1),
		"other algorithm":      relabel(tok, alg, map[string]string{keys.EdDSA: keys.MLDSA87, keys.MLDSA87: keys.EdDSA}[alg]),
		"no algorithm":         relabel(tok, alg, "none"),
		"garbage":              "%%%.@@@.***",
	}
	for name, tok := range cases {
		if _, err := Verify(tok, accepted, Audience{}, now, 5*time.Minute); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want ErrInvalid, got %v", name, err)
		}
	}
	// The audience: a binding that names a hub is good for that hub only; one that names none is good as before
	forThis := signP(t, priv, func(p *Payload) { p.Aud = "https://hub.example.org" })
	if _, err := Verify(forThis, accepted, Audience{URL: "https://hub.example.org"}, now, 5*time.Minute); err != nil {
		t.Fatalf("own audience: %v", err)
	}
	if _, err := Verify(forThis, accepted, Audience{URL: "https://other.example.org"}, now, 5*time.Minute); !errors.Is(err, ErrInvalid) {
		t.Fatal("another hub's binding must be refused")
	}
	if _, err := Verify(forThis, accepted, Audience{}, now, 5*time.Minute); !errors.Is(err, ErrInvalid) {
		t.Fatal("a binding with an audience needs a hub that knows its own")
	}
	if _, err := Verify(tok, accepted, Audience{URL: "https://hub.example.org"}, now, 5*time.Minute); err != nil {
		t.Fatalf("no audience in the binding, as before: %v", err)
	}
	required := Audience{URL: "https://hub.example.org", Required: true}
	if _, err := Verify(tok, accepted, required, now, 5*time.Minute); !errors.Is(err, ErrInvalid) {
		t.Fatal("once required, a binding without an audience is refused")
	}
	if _, err := Verify(forThis, accepted, required, now, 5*time.Minute); err != nil {
		t.Fatalf("required and named: %v", err)
	}
}

func mustJSON(p Payload) []byte {
	b, _ := json.Marshal(p)
	return b
}

func signP(t *testing.T, priv *keys.Private, edit func(*Payload)) string {
	p := valid()
	edit(&p)
	tok, err := Sign(priv, p)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// sign signs raw payload bytes, to test payloads Sign would never produce
func sign(t *testing.T, priv *keys.Private, payload []byte) string {
	return priv.JWS(Type, payload)
}

// relabel names another algorithm in the header of a token.
func relabel(tok, from, to string) string {
	parts := strings.Split(tok, ".")
	h, _ := keys.Decode(parts[0])
	return keys.Encode([]byte(strings.Replace(string(h), from, to, 1))) + "." + parts[1] + "." + parts[2]
}

// FuzzVerify feeds arbitrary tokens: Verify must never panic and never accept something that is not a binding
// signed by the accepted key.
func FuzzVerify(f *testing.F) {
	priv, _ := keys.Generate(keys.EdDSA)
	pub := priv.Public()
	accepted := map[string]*keys.Public{pub.Fingerprint(): pub}
	tok, _ := Sign(priv, valid())
	f.Add(tok)
	f.Add("a.b.c")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		p, err := Verify(s, accepted, Audience{}, now, 5*time.Minute)
		if err == nil && s != tok {
			// Ed25519 signatures are not malleable here, so only the original token may pass
			t.Fatalf("accepted a token that was not signed: %q → %+v", s, p)
		}
	})
}
