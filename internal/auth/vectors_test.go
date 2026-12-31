package auth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/michaelpietzsch/vinyl-mind/internal/keys"
)

const vectorsFile = "../../spec/signing-vectors.json"

type vector struct {
	Alg         string `json:"alg"`
	Seed        string `json:"seed"`
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
	PKCS8       string `json:"pkcs8"`
	Body        string `json:"body"`
	Message     string `json:"message"`
	Signature   string `json:"signature"`
}

type serverKey struct {
	Alg         string `json:"alg"`
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
}

type vectors struct {
	Comment    string      `json:"comment"`
	ServerKeys []serverKey `json:"server_keys"`
	Requests   []vector    `json:"requests"`
	Succession string      `json:"succession"`
	MoveKey    struct {
		Message string `json:"message"`
		Proof   string `json:"proof"`
	} `json:"move_key"`
}

func seed(from byte) []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = from + byte(i)
	}
	return b
}

// signFixed signs without randomness, so that the vectors come out the same every time.
func signFixed(t *testing.T, alg string, seed, msg []byte) []byte {
	if alg == keys.EdDSA {
		return ed25519.Sign(ed25519.NewKeyFromSeed(seed), msg)
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sk.SignDeterministic(msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func build(t *testing.T) vectors {
	v := vectors{Comment: "Test vectors for spec/signing.md. Binary values are base64url without padding. The seeds are " +
		"public: never use these keys. ML-DSA-87 signatures here are the deterministic variant of FIPS 204; a station " +
		"may sign with randomness, and verifies either."}
	station := map[string][]byte{keys.EdDSA: seed(0), keys.MLDSA87: seed(32)}
	server := map[string][]byte{keys.EdDSA: seed(64), keys.MLDSA87: seed(96)}
	fp := func(alg string, seed []byte) string {
		k, err := keys.FromSeed(alg, seed)
		if err != nil {
			t.Fatal(err)
		}
		return k.Fingerprint()
	}
	for _, alg := range []string{keys.EdDSA, keys.MLDSA87} {
		k, _ := keys.FromSeed(alg, station[alg])
		var sk any = ed25519.NewKeyFromSeed(station[alg])
		if alg == keys.MLDSA87 {
			sk, _ = mldsa.NewPrivateKey(mldsa.MLDSA87(), station[alg])
		}
		der, err := x509.MarshalPKCS8PrivateKey(sk)
		if err != nil {
			t.Fatal(err)
		}
		body := `{"a":1}`
		msg := Message(alg, fp(alg, server[alg]), "PUT", "/v1/profiles/profile-0123456789?x=1", []byte(body),
			"1790000000", "AAECAwQFBgcICQoLDA0ODw", k.Fingerprint())
		v.Requests = append(v.Requests, vector{Alg: alg, Seed: keys.Encode(station[alg]),
			PublicKey: k.Public().Encoded(), Fingerprint: k.Fingerprint(), PKCS8: keys.Encode(der), Body: body,
			Message:   string(msg),
			Signature: keys.Encode(signFixed(t, alg, station[alg], msg))})
	}
	ed, _ := keys.FromSeed(keys.EdDSA, server[keys.EdDSA])
	ml, _ := keys.FromSeed(keys.MLDSA87, server[keys.MLDSA87])
	for _, k := range []*keys.Private{ed, ml} {
		v.ServerKeys = append(v.ServerKeys, serverKey{k.Alg(), k.Public().Encoded(), k.Fingerprint()})
	}
	v.Succession = keys.NewServer(ed, ml).Succession()
	msg := MoveKeyMessage(ml.Fingerprint(), v.Requests[0].Fingerprint, v.Requests[1].Fingerprint)
	v.MoveKey.Message = string(msg)
	v.MoveKey.Proof = keys.Encode(signFixed(t, keys.MLDSA87, station[keys.MLDSA87], msg))
	return v
}

// The vectors a station implementer tests against are what this code produces, and what it accepts.
// VINYL_MIND_WRITE_VECTORS=1 writes them anew after a deliberate change of the specification.
func TestVectors(t *testing.T) {
	want := build(t)
	b, _ := json.MarshalIndent(want, "", "  ")
	b = append(b, '\n')
	if os.Getenv("VINYL_MIND_WRITE_VECTORS") != "" {
		if err := os.WriteFile(filepath.FromSlash(vectorsFile), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	have, err := os.ReadFile(filepath.FromSlash(vectorsFile))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.ReplaceAll(have, []byte("\r\n"), []byte("\n")), b) {
		t.Fatal("spec/signing-vectors.json is not what this code produces")
	}
	for _, r := range want.Requests {
		pub, err := keys.ParsePublic(r.Alg, r.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		sig, _ := keys.Decode(r.Signature)
		if !pub.Verify([]byte(r.Message), sig) {
			t.Errorf("%s: the vector does not verify", r.Alg)
		}
	}
	pub, _ := keys.ParsePublic(keys.MLDSA87, want.Requests[1].PublicKey)
	if proof, _ := keys.Decode(want.MoveKey.Proof); !pub.Verify([]byte(want.MoveKey.Message), proof) {
		t.Error("move: the proof does not verify")
	}
}
