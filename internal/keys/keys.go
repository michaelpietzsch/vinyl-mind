// Package keys handles the two kinds of signing keys, fingerprints and signed documents (JWS compact serialisation,
// RFC 7515), with the encodings of spec/signing.md: Ed25519 (JOSE name EdDSA, RFC 8037) for stations that joined
// with it, and ML-DSA-87 (FIPS 204, RFC 9964), which a quantum computer does not break, for everything new.
//
// A key knows its algorithm, and the algorithm is never read from what is being verified: a signature is checked
// with the key that was accepted, or not at all.
//
// JWSVerify is what a station does before it looks at a model; it lives here as the reference and for the tests.
package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/edwards25519"
)

// The algorithms, by their JOSE names: the "alg" of a JWS, of a join and in the database.
const (
	EdDSA   = "EdDSA"
	MLDSA87 = "ML-DSA-87"
)

// The "typ" of the documents the hub signs. It keeps one kind of document from being taken for another.
const (
	JWSType        = "vinyl-mind-model+json"      // a global model
	StateType      = "vinyl-mind-state+json"      // the hub's statement about a model's status
	SuccessionType = "vinyl-mind-succession+json" // the hub's old key names its new one
)

// ErrSignature is any key, signature or token that cannot be decoded or does not verify.
var ErrSignature = errors.New("signature")

func sigErr(msg string) error { return fmt.Errorf("%w: %s", ErrSignature, msg) }

var b64url = base64.RawURLEncoding.Strict()

// Encode is base64url without padding.
func Encode(b []byte) string { return b64url.EncodeToString(b) }

// Decode is strict base64url without padding, so that one value has exactly one spelling.
func Decode(s string) ([]byte, error) {
	b, err := b64url.DecodeString(s)
	if err != nil {
		return nil, sigErr("not base64url without padding")
	}
	return b, nil
}

// ─── Public keys ───────────────────────────────────────────────────────────

// Public is a public key of either algorithm.
type Public struct {
	alg string
	raw []byte
	ml  *mldsa.PublicKey // set for ML-DSA-87
}

// Alg is the key's algorithm.
func (p *Public) Alg() string { return p.alg }

// Encoded is the raw public key in base64url, as it travels.
func (p *Public) Encoded() string { return Encode(p.raw) }

// Fingerprint is "SHA256:" and the SHA-256 of the raw public key in standard base64 without padding. It is computed
// the same way for both algorithms: their raw keys differ in length, so no value is a key of both.
func (p *Public) Fingerprint() string {
	sum := sha256.Sum256(p.raw)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// Equal reports whether two keys are the same.
func (p *Public) Equal(o *Public) bool {
	return p != nil && o != nil && p.alg == o.alg && bytes.Equal(p.raw, o.raw)
}

// Verify reports whether sig is this key's signature of msg. ML-DSA is used with the empty context, as RFC 9964
// demands for JOSE; what separates one kind of message from another is in the message itself.
func (p *Public) Verify(msg, sig []byte) bool {
	if p.alg == MLDSA87 {
		return mldsa.Verify(p.ml, msg, sig, nil) == nil
	}
	return len(sig) == ed25519.SignatureSize && ed25519.Verify(p.raw, msg, sig)
}

// SignatureSize is the length of a signature of the algorithm in bytes, 0 for an algorithm this package lacks.
func SignatureSize(alg string) int {
	switch alg {
	case EdDSA:
		return ed25519.SignatureSize
	case MLDSA87:
		return mldsa.MLDSA87SignatureSize
	}
	return 0
}

// ParsePublic decodes a public key of the given algorithm in base64url.
func ParsePublic(alg, s string) (*Public, error) {
	b, err := Decode(s)
	if err != nil {
		return nil, err
	}
	return newPublic(alg, b)
}

// ParseAnyPublic decodes a public key whose algorithm follows from its length, for a configuration file.
func ParseAnyPublic(s string) (*Public, error) {
	b, err := Decode(s)
	if err != nil {
		return nil, err
	}
	switch len(b) {
	case ed25519.PublicKeySize:
		return newPublic(EdDSA, b)
	case mldsa.MLDSA87PublicKeySize:
		return newPublic(MLDSA87, b)
	}
	return nil, sigErr("neither an Ed25519 nor an ML-DSA-87 public key")
}

func newPublic(alg string, b []byte) (*Public, error) {
	switch alg {
	case EdDSA:
		if len(b) != ed25519.PublicKeySize {
			return nil, sigErr("an Ed25519 public key has 32 bytes")
		}
		// A key must be a point of the prime-order subgroup: for the eight points of small order one fixed
		// signature verifies every message, so "signed" would prove nothing about who holds the key
		p, err := new(edwards25519.Point).SetBytes(b)
		if err != nil {
			return nil, sigErr("not a point on the curve")
		}
		if new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 1 {
			return nil, sigErr("a point of small order is not a key")
		}
		return &Public{alg: EdDSA, raw: b}, nil
	case MLDSA87:
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), b)
		if err != nil {
			return nil, sigErr("an ML-DSA-87 public key has 2592 bytes")
		}
		return &Public{alg: MLDSA87, raw: b, ml: pk}, nil
	}
	return nil, sigErr("unknown algorithm")
}

// ─── Private keys ──────────────────────────────────────────────────────────

// Private is a signing key of either algorithm.
type Private struct {
	pub *Public
	ed  ed25519.PrivateKey
	ml  *mldsa.PrivateKey
}

// Public is the public half.
func (k *Private) Public() *Public { return k.pub }

// Alg is the key's algorithm.
func (k *Private) Alg() string { return k.pub.alg }

// Fingerprint is the fingerprint of the public half.
func (k *Private) Fingerprint() string { return k.pub.Fingerprint() }

// Sign signs msg.
func (k *Private) Sign(msg []byte) []byte {
	if k.ml == nil {
		return ed25519.Sign(k.ed, msg)
	}
	sig, err := k.ml.Sign(nil, msg, nil)
	if err != nil {
		panic(err) // only without ML-DSA in the crypto module, and then the key could not have been made
	}
	return sig
}

// Generate makes a new key.
func Generate(alg string) (*Private, error) {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return FromSeed(alg, seed)
}

// FromSeed makes the key that belongs to a 32-byte seed, which is how both algorithms keep a private key.
func FromSeed(alg string, seed []byte) (*Private, error) {
	switch alg {
	case EdDSA:
		if len(seed) != ed25519.SeedSize {
			return nil, sigErr("a seed has 32 bytes")
		}
		return fromEd25519(ed25519.NewKeyFromSeed(seed)), nil
	case MLDSA87:
		sk, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
		if err != nil {
			return nil, err
		}
		return fromMLDSA(sk), nil
	}
	return nil, sigErr("unknown algorithm")
}

func fromEd25519(sk ed25519.PrivateKey) *Private {
	return &Private{ed: sk, pub: &Public{alg: EdDSA, raw: sk.Public().(ed25519.PublicKey)}}
}

func fromMLDSA(sk *mldsa.PrivateKey) *Private {
	return &Private{ml: sk, pub: &Public{alg: MLDSA87, raw: sk.PublicKey().Bytes(), ml: sk.PublicKey()}}
}

func (k *Private) pem() ([]byte, error) {
	var sk any = k.ed
	if k.ml != nil {
		sk = k.ml
	}
	der, err := x509.MarshalPKCS8PrivateKey(sk)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ─── The server's keys ─────────────────────────────────────────────────────

// Server holds the server's signing keys: one per algorithm, so that a station gets everything signed with the
// algorithm of its own key.
type Server struct {
	ed, ml     *Private
	succession string
}

// NewServer returns the server's keys. ml may be nil: a key file of an older version that no server has started
// with yet.
func NewServer(ed, ml *Private) *Server {
	s := &Server{ed: ed, ml: ml}
	if ml != nil {
		payload, _ := json.Marshal(Succession{Spec: "vinyl-mind/succession", From: ed.Fingerprint(),
			To: ml.Fingerprint(), Alg: ml.Alg()})
		s.succession = ed.JWS(SuccessionType, payload) // Ed25519 signs the same bytes the same way every time
	}
	return s
}

// For returns the server's key of an algorithm, or nil.
func (s *Server) For(alg string) *Private {
	switch alg {
	case EdDSA:
		return s.ed
	case MLDSA87:
		return s.ml
	}
	return nil
}

// All lists the server's keys, the older algorithm first.
func (s *Server) All() []*Private {
	if s.ml == nil {
		return []*Private{s.ed}
	}
	return []*Private{s.ed, s.ml}
}

// Fingerprint is the fingerprint of the Ed25519 key, the server's identity since its first version.
func (s *Server) Fingerprint() string { return s.ed.Fingerprint() }

// Succession is the statement of the Ed25519 key that the ML-DSA-87 key is the same server's: a station that
// accepted the first may accept the second without asking its user again.
func (s *Server) Succession() string { return s.succession }

// Succession is what the statement says.
type Succession struct {
	Spec string `json:"spec"`
	From string `json:"from"` // fingerprint of the key that signs the statement
	To   string `json:"to"`   // fingerprint of the key that follows it
	Alg  string `json:"alg"`  // the algorithm of that key
}

// VerifySuccession reports whether token, signed with the accepted key old, names next as its successor.
func VerifySuccession(old, next *Public, token string) error {
	payload, err := JWSOpen(old, SuccessionType, token)
	if err != nil {
		return err
	}
	var s Succession
	if json.Unmarshal(payload, &s) != nil || s.From != old.Fingerprint() || s.To != next.Fingerprint() ||
		s.Alg != next.Alg() {
		return sigErr("succession names other keys")
	}
	return nil
}

// LoadServer returns the server's signing keys, creating them on first start, readable only by their owner. Losing
// them means every station has to accept a new key; leaking them lets anyone sign models in the server's name.
// They belong in the backup and nowhere else.
//
// Both keys live in one file, the Ed25519 key first: an older version reads the first and ignores the rest, and a
// backup of the file always holds both. A file from before ML-DSA gets the second key when extend is set; only the
// server itself does that, once, so that no command running next to it can write another one.
func LoadServer(path string, extend bool) (*Server, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return createServer(path)
	}
	if err != nil {
		return nil, err
	}
	ed, ml, err := parseServer(path, raw)
	if err != nil {
		return nil, err
	}
	if ml == nil && extend {
		if ml, err = Generate(MLDSA87); err != nil {
			return nil, err
		}
		block, err := ml.pem()
		if err != nil {
			return nil, err
		}
		if len(raw) > 0 && raw[len(raw)-1] != '\n' {
			raw = append(raw, '\n')
		}
		if err := replaceFile(path, append(raw, block...)); err != nil {
			return nil, fmt.Errorf("adding the ML-DSA-87 key to %s: %w", path, err)
		}
	}
	return NewServer(ed, ml), nil
}

func createServer(path string) (*Server, error) {
	ed, err := Generate(EdDSA)
	if err != nil {
		return nil, err
	}
	ml, err := Generate(MLDSA87)
	if err != nil {
		return nil, err
	}
	var out []byte
	for _, k := range []*Private{ed, ml} {
		block, err := k.pem()
		if err != nil {
			return nil, err
		}
		out = append(out, block...)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(out); err != nil {
		f.Close()
		return nil, err
	}
	return NewServer(ed, ml), f.Close()
}

// replaceFile puts new content in place of a file in one step: whatever happens, the old or the new content is
// there, never a part of one.
func replaceFile(path string, content []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".server-key-*") // created with mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // after the rename there is nothing left to remove
	if _, err := f.Write(content); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func parseServer(path string, raw []byte) (ed, ml *Private, err error) {
	for {
		var block *pem.Block
		if block, raw = pem.Decode(raw); block == nil {
			break
		}
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", path, err)
		}
		switch sk := k.(type) {
		case ed25519.PrivateKey:
			if ed != nil {
				return nil, nil, fmt.Errorf("%s: two Ed25519 keys", path)
			}
			ed = fromEd25519(sk)
		case *mldsa.PrivateKey:
			if ml != nil || sk.PublicKey().Parameters() != mldsa.MLDSA87() {
				return nil, nil, fmt.Errorf("%s: more than one ML-DSA key, or not ML-DSA-87", path)
			}
			ml = fromMLDSA(sk)
		default:
			return nil, nil, fmt.Errorf("%s: a key that is neither Ed25519 nor ML-DSA-87", path)
		}
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		// A truncated second block must not pass for a file that has none: the server would add another key
		return nil, nil, fmt.Errorf("%s: not a PEM block", path)
	}
	if ed == nil {
		return nil, nil, fmt.Errorf("%s: no Ed25519 key", path)
	}
	return ed, ml, nil
}

// ─── Signed documents ──────────────────────────────────────────────────────

// Header is the protected header of every JWS here.
type Header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// JWS signs a payload under the given "typ".
func (k *Private) JWS(typ string, payload []byte) string {
	h, _ := json.Marshal(Header{Alg: k.Alg(), Typ: typ, Kid: k.Fingerprint()})
	input := Encode(h) + "." + Encode(payload)
	return input + "." + Encode(k.Sign([]byte(input)))
}

// JWSOpen checks header, key ID and signature of a token and returns its payload. The header has to name the
// algorithm of the accepted key: it is compared, never followed.
func JWSOpen(pub *Public, typ, token string) ([]byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, sigErr("not a JWS in compact serialisation")
	}
	rawHeader, err := Decode(parts[0])
	if err != nil {
		return nil, err
	}
	var h Header
	if json.Unmarshal(rawHeader, &h) != nil || h.Alg != pub.alg || h.Typ != typ {
		return nil, sigErr("unexpected JWS header")
	}
	if h.Kid != pub.Fingerprint() {
		return nil, sigErr("signed with another key")
	}
	sig, err := Decode(parts[2])
	if err != nil {
		return nil, err
	}
	if !pub.Verify([]byte(parts[0]+"."+parts[1]), sig) {
		return nil, sigErr("signature does not verify")
	}
	return Decode(parts[1])
}

// JWSVerify checks a signed model and that its payload names the same server; it returns the payload. Nothing in
// the payload is trusted before this succeeds.
func JWSVerify(pub *Public, token string) ([]byte, error) {
	payload, err := JWSOpen(pub, JWSType, token)
	if err != nil {
		return nil, err
	}
	var p struct {
		Server string `json:"server"`
	}
	if json.Unmarshal(payload, &p) != nil || p.Server != pub.Fingerprint() {
		return nil, sigErr("payload names another server")
	}
	return payload, nil
}
