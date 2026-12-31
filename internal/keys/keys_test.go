package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestFingerprint(t *testing.T) {
	// Public key of test 1 in RFC 8032; the same vector is in spec/signing.md for station implementers
	raw, _ := hex.DecodeString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	if Encode(raw) != "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" {
		t.Fatalf("base64url %s", Encode(raw))
	}
	pub, err := ParsePublic(EdDSA, Encode(raw))
	if err != nil || pub.Fingerprint() != "SHA256:If4x36FUomFia/hUBG/SJxt77UtqvkWqWId+9H+XIbk" {
		t.Fatalf("round trip through base64url: %v", err)
	}
	for _, bad := range []string{Encode(raw[:31]), Encode(raw) + "=", strings.ReplaceAll(Encode(raw), "_", "/"), "!"} {
		if _, err := ParsePublic(EdDSA, bad); !errors.Is(err, ErrSignature) {
			t.Errorf("%q must be refused", bad)
		}
	}
}

func TestParsePublic(t *testing.T) {
	for _, alg := range []string{EdDSA, MLDSA87} {
		k, err := Generate(alg)
		if err != nil {
			t.Fatal(err)
		}
		for name, parse := range map[string]func(string) (*Public, error){
			"named":     func(s string) (*Public, error) { return ParsePublic(alg, s) },
			"by length": ParseAnyPublic,
		} {
			pub, err := parse(k.Public().Encoded())
			if err != nil || pub.Alg() != alg || !pub.Equal(k.Public()) || !pub.Verify([]byte("m"), k.Sign([]byte("m"))) {
				t.Errorf("%s %s: %v", alg, name, err)
			}
			if _, err := parse(k.Public().Encoded()[4:]); !errors.Is(err, ErrSignature) {
				t.Errorf("%s %s: a shortened key: %v", alg, name, err)
			}
		}
		for _, other := range []string{EdDSA, MLDSA87, "ML-DSA-44", "none", ""} {
			if _, err := ParsePublic(other, k.Public().Encoded()); other != alg && !errors.Is(err, ErrSignature) {
				t.Errorf("a key of %s as %q: %v", alg, other, err)
			}
		}
		if k.Public().Verify([]byte("m"), nil) || k.Public().Verify([]byte("m"), make([]byte, SignatureSize(alg))) {
			t.Errorf("%s: an empty signature verifies", alg)
		}
	}
	if SignatureSize("none") != 0 {
		t.Error("an unknown algorithm has no signatures")
	}
}

func TestLoadServer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "server-key.pem")
	k1, err := LoadServer(path, false)
	if err != nil {
		t.Fatal(err)
	}
	// Windows has no Unix permission bits; there the file inherits the ACL of the data directory
	if info, _ := os.Stat(path); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("key file mode %v, want 0600", info.Mode().Perm())
	}
	k2, err := LoadServer(path, true)
	if err != nil || k1.Fingerprint() != k2.Fingerprint() || k1.For(MLDSA87).Fingerprint() != k2.For(MLDSA87).Fingerprint() {
		t.Fatalf("second start must load the same keys: %v", err)
	}
	if k1.Succession() == "" || k1.Succession() != k2.Succession() {
		t.Error("the succession must be the same after every start")
	}
	whole, _ := os.ReadFile(path)
	for name, content := range map[string][]byte{
		"not a key":             []byte("not a key"),
		"empty":                 nil,
		"cut in the second key": whole[:len(whole)-40],
		"only the second key":   whole[bytes.LastIndex(whole, []byte("-----BEGIN")):],
		"the Ed25519 key twice": append(bytes.Clone(whole[:bytes.LastIndex(whole, []byte("-----BEGIN"))]), whole...),
		"something else behind": append(bytes.Clone(whole), "-----BEGIN"...),
	} {
		_ = os.WriteFile(path, content, 0o600)
		if _, err := LoadServer(path, true); err == nil {
			t.Errorf("%s: a broken key file must be an error, not a new key", name)
		}
		if after, _ := os.ReadFile(path); !bytes.Equal(after, content) {
			t.Errorf("%s: the file was changed", name)
		}
	}
}

// The key file of a server from before ML-DSA-87: it keeps its key, byte for byte, in front of the new one, so that
// the older version still starts with the file.
func TestLoadServerExtends(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server-key.pem")
	old, _ := Generate(EdDSA)
	before, _ := old.pem()
	_ = os.WriteFile(path, before, 0o600)

	asIs, err := LoadServer(path, false)
	if err != nil || asIs.Fingerprint() != old.Fingerprint() || asIs.For(MLDSA87) != nil || asIs.Succession() != "" ||
		len(asIs.All()) != 1 {
		t.Fatalf("without extend: %+v %v", asIs, err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(after, before) {
		t.Fatal("without extend the file must stay as it is")
	}
	ks, err := LoadServer(path, true)
	if err != nil || ks.Fingerprint() != old.Fingerprint() || ks.For(MLDSA87) == nil {
		t.Fatalf("extend: %v", err)
	}
	after, _ := os.ReadFile(path)
	if !bytes.HasPrefix(after, before) {
		t.Fatal("the old key must stay in front, unchanged")
	}
	if info, _ := os.Stat(path); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("key file mode %v, want 0600", info.Mode().Perm())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("a temporary file stayed: %v", entries)
	}
	// What a server from before does with the file
	block, _ := pem.Decode(after)
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err != nil || !old.ed.Equal(k.(ed25519.PrivateKey)) {
		t.Fatalf("the older version must find its key: %v", err)
	}
	again, err := LoadServer(path, true)
	if err != nil || again.For(MLDSA87).Fingerprint() != ks.For(MLDSA87).Fingerprint() {
		t.Fatalf("the next start: %v", err)
	}
}

func TestSuccession(t *testing.T) {
	ed, _ := Generate(EdDSA)
	ml, _ := Generate(MLDSA87)
	otherEd, _ := Generate(EdDSA)
	otherML, _ := Generate(MLDSA87)
	token := NewServer(ed, ml).Succession()
	if err := VerifySuccession(ed.Public(), ml.Public(), token); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(Succession{From: ed.Fingerprint(), To: ml.Fingerprint(), Alg: ml.Alg()})
	for name, c := range map[string]struct {
		old, next *Public
		token     string
	}{
		"another old key":      {otherEd.Public(), ml.Public(), token},
		"another new key":      {ed.Public(), otherML.Public(), token},
		"signed by the new":    {ed.Public(), ml.Public(), ml.JWS(SuccessionType, payload)},
		"signed by a stranger": {ed.Public(), ml.Public(), otherEd.JWS(SuccessionType, payload)},
		"another document":     {ed.Public(), ml.Public(), ed.JWS(StateType, payload)},
		"nothing":              {ed.Public(), ml.Public(), ""},
	} {
		if err := VerifySuccession(c.old, c.next, c.token); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestJWS(t *testing.T) {
	for _, alg := range []string{EdDSA, MLDSA87} {
		t.Run(alg, func(t *testing.T) { jws(t, alg) })
	}
}

func jws(t *testing.T, alg string) {
	priv, _ := Generate(alg)
	pub := priv.Public()
	otherPriv, _ := Generate(alg)
	otherPub := otherPriv.Public()
	payload := []byte(`{"server":"` + pub.Fingerprint() + `","version":3}`)
	token := priv.JWS(JWSType, payload)
	got, err := JWSVerify(pub, token)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("verify: %v", err)
	}
	header := func(alg string) string {
		return Encode([]byte(`{"alg":"` + alg + `","typ":"` + JWSType + `","kid":"` + pub.Fingerprint() + `"}`))
	}
	parts := strings.Split(token, ".")
	if parts[0] != header(alg) {
		t.Fatalf("header %s", parts[0])
	}
	tampered := parts[0] + "." + Encode([]byte(strings.Replace(string(payload), "3", "4", 1))) + "." + parts[2]
	other := map[string]string{EdDSA: MLDSA87, MLDSA87: EdDSA}[alg]
	cases := map[string]struct {
		pub   *Public
		token string
	}{
		"tampered payload":             {pub, tampered},
		"other server key":             {otherPub, token},
		"not three parts":              {pub, parts[0] + "." + parts[1]},
		"payload names another server": {otherPub, otherPriv.JWS(JWSType, payload)},
		"no algorithm":                 {pub, header("none") + "." + parts[1] + "." + parts[2]},
		"no algorithm, no signature":   {pub, header("none") + "." + parts[1] + "."},
		"the other algorithm":          {pub, header(other) + "." + parts[1] + "." + parts[2]},
		"another kind of document":     {pub, priv.JWS(StateType, payload)},
	}
	for name, c := range cases {
		if _, err := JWSVerify(c.pub, c.token); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: want a signature error, got %v", name, err)
		}
	}
}
