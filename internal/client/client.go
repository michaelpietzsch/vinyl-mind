// Package client is a minimal station: it joins, signs its requests and verifies models as spec/signing.md
// describes. It serves the tests and shows a station implementer the whole exchange in one place.
package client

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/michaelpietzsch/vinyl-mind/internal/auth"
	"github.com/michaelpietzsch/vinyl-mind/internal/keys"
)

// Station talks to one server with one key.
type Station struct {
	Base      string // e.g. https://vinyl-mind.example.org
	Key       *keys.Private
	ServerKey *keys.Public // accepted at the first connection, of the algorithm of Key; models are verified against it
	HTTP      *http.Client
	Now       func() time.Time
	Client    string // "name/version" for the Vinyl-Mind-Client header, e.g. "vinyl-check/1.2.0"
}

// ServerInfo is the answer of GET /v1/server.
type ServerInfo struct {
	PublicKey        string    `json:"public_key"`  // Ed25519, for protocol version 1
	Fingerprint      string    `json:"fingerprint"` // of public_key
	Keys             []KeyInfo `json:"keys"`        // what the server signs with; absent before ML-DSA-87
	Join             string    `json:"join"`
	FeatureVersions  []int     `json:"feature_versions"`
	Clients          []string  `json:"clients"`
	ConnectURL       string    `json:"connect_url"`
	DetectorVersions []string  `json:"detector_versions"`
	Time             int64     `json:"time"`
}

// KeyInfo is one of the server's keys.
type KeyInfo struct {
	Alg         string `json:"alg"`
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
	Succession  string `json:"succession"` // the Ed25519 key's statement that this key is the same server's
}

// Key returns the server's key of an algorithm, checked against its fingerprint.
func (i *ServerInfo) Key(alg string) (*KeyInfo, *keys.Public, error) {
	all := i.Keys
	if all == nil {
		all = []KeyInfo{{Alg: keys.EdDSA, PublicKey: i.PublicKey, Fingerprint: i.Fingerprint}}
	}
	for _, k := range all {
		if k.Alg != alg {
			continue
		}
		pub, err := keys.ParsePublic(alg, k.PublicKey)
		if err != nil {
			return nil, nil, err
		}
		if pub.Fingerprint() != k.Fingerprint {
			return nil, nil, fmt.Errorf("server key does not match its fingerprint")
		}
		return &k, pub, nil
	}
	return nil, nil, fmt.Errorf("the server has no %s key", alg)
}

func (s *Station) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Station) http() *http.Client {
	if s.HTTP != nil {
		return s.HTTP
	}
	return http.DefaultClient
}

// Fingerprint is the station's own key fingerprint.
func (s *Station) Fingerprint() string { return s.Key.Fingerprint() }

// Connect fetches the server key that goes with the station's own. A real station shows its fingerprint to the user and stores it; it only ever
// accepts a different key when the user says so.
func (s *Station) Connect() (*ServerInfo, error) {
	info, err := s.Info()
	if err != nil {
		return nil, err
	}
	_, pub, err := info.Key(s.Key.Alg())
	if err != nil {
		return nil, err
	}
	if s.ServerKey != nil && !s.ServerKey.Equal(pub) {
		return nil, fmt.Errorf("server key changed: %s", pub.Fingerprint())
	}
	s.ServerKey = pub
	return info, nil
}

// Info is the answer of GET /v1/server, unchecked.
func (s *Station) Info() (*ServerInfo, error) {
	resp, err := s.http().Get(s.Base + "/v1/server")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var info ServerInfo
	return &info, json.NewDecoder(resp.Body).Decode(&info)
}

// MoveKey gives the station an ML-DSA-87 key in place of its Ed25519 key (spec/signing.md). The server's new key is
// accepted only on the word of the old one. A real station stores the new key before it sends this, and after a lost
// answer asks with it whether the server already knows it.
func (s *Station) MoveKey(next *keys.Private) (*Response, error) {
	info, err := s.Info()
	if err != nil {
		return nil, err
	}
	k, pub, err := info.Key(next.Alg())
	if err != nil {
		return nil, err
	}
	if err := keys.VerifySuccession(s.ServerKey, pub, k.Succession); err != nil {
		return nil, err
	}
	resp, err := s.Do(http.MethodPut, "/v1/me/key", map[string]string{"alg": next.Alg(),
		"public_key": next.Public().Encoded(),
		"proof":      keys.Encode(next.Sign(auth.MoveKeyMessage(pub.Fingerprint(), s.Fingerprint(), next.Fingerprint())))}, nil)
	if err == nil && resp.Status == http.StatusOK {
		s.Key, s.ServerKey = next, pub
	}
	return resp, err
}

// Response is a decoded answer.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// JSON decodes the body.
func (r *Response) JSON(v any) error { return json.Unmarshal(r.Body, v) }

// Do sends a signed request. body may be nil, raw bytes or a value to encode as JSON.
func (s *Station) Do(method, target string, body any, header http.Header) (*Response, error) {
	var raw []byte
	switch b := body.(type) {
	case nil:
	case []byte:
		raw = b
	default:
		var err error
		if raw, err = json.Marshal(b); err != nil {
			return nil, err
		}
	}
	req, err := http.NewRequest(method, s.Base+target, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	for k, vs := range header {
		req.Header[k] = vs
	}
	if raw != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if s.Client != "" {
		req.Header.Set(auth.HClient, s.Client)
	}
	for k, vs := range auth.Sign(s.Key, s.ServerKey.Fingerprint(), method, target, raw, s.now()) {
		req.Header[k] = vs
	}
	resp, err := s.http().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	return &Response{Status: resp.StatusCode, Header: resp.Header, Body: out}, err
}

// Join registers the station's key, with an invitation code or without (then it waits for approval).
func (s *Station) Join(invitation *string) (*Response, error) {
	return s.JoinBound(invitation, "")
}

// JoinBound joins with an invitation and the binding an account service signed for it (docs/connect.md).
func (s *Station) JoinBound(invitation *string, binding string) (*Response, error) {
	body := map[string]any{"public_key": s.Key.Public().Encoded()}
	if s.Key.Alg() != keys.EdDSA {
		body["alg"] = s.Key.Alg() // a server from before ML-DSA-87 refuses a field it does not know
	}
	if invitation != nil {
		body["invitation"] = *invitation
	}
	if binding != "" {
		body["binding"] = binding
	}
	return s.Do(http.MethodPost, "/v1/join", body, nil)
}

// VerifyModel checks a model's JWS against the accepted server key and returns its payload.
func (s *Station) VerifyModel(jws string) ([]byte, error) {
	return keys.JWSVerify(s.ServerKey, jws)
}
