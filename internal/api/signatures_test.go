package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/michaelpietzsch/vinyl-mind/internal/auth"
	"github.com/michaelpietzsch/vinyl-mind/internal/client"
	"github.com/michaelpietzsch/vinyl-mind/internal/config"
	"github.com/michaelpietzsch/vinyl-mind/internal/keys"
	"github.com/michaelpietzsch/vinyl-mind/internal/store"
)

// Stations of protocol version 1 read public_key and fingerprint and nothing else: both stay the Ed25519 key's. The
// new list offers both keys, the second with the word of the first.
func TestServerOffersBothKeys(t *testing.T) {
	e := newEnv(t, nil)
	info, err := e.stationWith(keys.EdDSA).Info()
	if err != nil {
		t.Fatal(err)
	}
	old, err := keys.ParsePublic(keys.EdDSA, info.PublicKey)
	if err != nil || old.Fingerprint() != info.Fingerprint || info.Fingerprint != e.srv.Fingerprint() {
		t.Fatalf("version 1: %+v %v", info, err)
	}
	if len(info.Keys) != 2 || info.Keys[0].Fingerprint != info.Fingerprint || info.Keys[0].Succession != "" {
		t.Fatalf("keys: %+v", info.Keys)
	}
	k, next, err := info.Key(keys.MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.VerifySuccession(old, next, k.Succession); err != nil {
		t.Fatal(err)
	}
}

// moveBody is a correct request to move s to next, for tests that then change something.
func (e *env) moveBody(s *client.Station, next *keys.Private) map[string]any {
	return map[string]any{"alg": next.Alg(), "public_key": next.Public().Encoded(), "proof": keys.Encode(next.Sign(
		auth.MoveKeyMessage(e.srv.keys.For(keys.MLDSA87).Fingerprint(), s.Fingerprint(), next.Fingerprint())))}
}

// The whole change of a station with a model and contributions: it stays the same station, gets everything signed
// with the server's other key from then on, and its old key is worth nothing.
func TestMoveKey(t *testing.T) {
	e := newEnv(t, nil)
	var stations []*client.Station
	for i := range 3 {
		s := e.stationWith(keys.EdDSA)
		code := "invitation-code"
		if r, _ := s.Join(&code); r.Status != http.StatusCreated {
			t.Fatalf("join: %s", r.Body)
		}
		st, _ := e.store.Station(s.Fingerprint())
		_ = e.store.SetOperatorTrust(st.ID, 1, true)
		do(t, s, "PUT", "/v1/profiles/"+profileA, contributionWith(t, 1+0.01*float64(i)), 200)
		stations = append(stations, s)
	}
	if _, err := e.hub.Combine(e.now, false); err != nil {
		t.Fatal(err)
	}
	s := stations[0]
	const target = "/v1/models?feature_version=1&detector_version=1"
	before := do(t, s, "GET", target, nil, 200)
	oldKey, oldServer, was := s.Key, s.ServerKey, s.Fingerprint()
	stBefore, _ := e.store.Station(was)

	next, _ := keys.Generate(keys.MLDSA87)
	r, err := s.MoveKey(next)
	if err != nil || r.Status != 200 {
		t.Fatalf("move: %v %s", err, r.Body)
	}
	var out struct{ Station, Alg, Status, Server string }
	_ = r.JSON(&out)
	if out.Station != next.Fingerprint() || out.Alg != keys.MLDSA87 || out.Status != store.Active ||
		out.Server != s.ServerKey.Fingerprint() || s.ServerKey.Equal(oldServer) {
		t.Fatalf("answer: %+v", out)
	}
	st, _ := e.store.Station(next.Fingerprint())
	if st == nil || st.ID != stBefore.ID || !st.TrustOperator || st.Profiles != 1 || st.JoinedFP != was {
		t.Fatalf("after the move: %+v", st)
	}
	var me struct {
		Station, Alg string
		Profiles     []any
	}
	_ = do(t, s, "GET", "/v1/me", nil, 200).JSON(&me)
	if me.Station != next.Fingerprint() || me.Alg != keys.MLDSA87 || len(me.Profiles) != 1 {
		t.Fatalf("me: %+v", me)
	}
	// Nothing new to fetch: the models are the same
	if r, _ := s.Do("GET", target, nil, http.Header{"If-None-Match": {before.Header.Get("ETag")}}); r.Status != 304 {
		t.Fatalf("poll after the move: %d", r.Status)
	}
	var ms struct {
		Candidate struct {
			JWS      string `json:"jws"`
			StateJWS string `json:"state_jws"`
		}
	}
	_ = do(t, s, "GET", target, nil, 200).JSON(&ms)
	if _, err := s.VerifyModel(ms.Candidate.JWS); err != nil {
		t.Fatalf("model for the new key: %v", err)
	}
	if _, err := keys.JWSOpen(s.ServerKey, keys.StateType, ms.Candidate.StateJWS); err != nil {
		t.Fatalf("state for the new key: %v", err)
	}
	if _, err := keys.JWSVerify(oldServer, ms.Candidate.JWS); err == nil {
		t.Fatal("still signed with the old key")
	}
	// The others go on as before
	_ = do(t, stations[1], "GET", target, nil, 200).JSON(&ms)
	if _, err := stations[1].VerifyModel(ms.Candidate.JWS); err != nil {
		t.Fatalf("model for an Ed25519 key: %v", err)
	}
	// The old key: unknown, and it does not come back
	gone := &client.Station{Base: s.Base, Key: oldKey, ServerKey: oldServer, Now: s.Now, Client: s.Client}
	if r := do(t, gone, "GET", "/v1/me", nil, 401); errorCode(r) != "unknown_key" {
		t.Fatalf("old key: %s", r.Body)
	}
	code := "invitation-code"
	if r, _ := gone.Join(&code); r.Status != 409 || errorCode(r) != "key_in_use" {
		t.Fatalf("old key joins again: %d %s", r.Status, r.Body)
	}
	// One way only, and only once
	other, _ := keys.Generate(keys.MLDSA87)
	if r := do(t, s, "PUT", "/v1/me/key", e.moveBody(s, other), 409); errorCode(r) != "key_current" {
		t.Fatalf("second move: %s", r.Body)
	}
	events, _ := e.store.Events(1)
	if len(events) != 1 || events[0].Action != "key" || !strings.Contains(events[0].Detail, was) {
		t.Fatalf("event: %+v", events)
	}
}

func TestMoveKeyRefusals(t *testing.T) {
	e := newEnv(t, nil)
	s := e.stationWith(keys.EdDSA)
	code := "invitation-code"
	_, _ = s.Join(&code)
	neighbour := e.stationWith(keys.MLDSA87)
	_, _ = neighbour.Join(&code)
	next, _ := keys.Generate(keys.MLDSA87)
	stranger, _ := keys.Generate(keys.MLDSA87)
	ed, _ := keys.Generate(keys.EdDSA)
	with := func(k string, v any) map[string]any {
		b := e.moveBody(s, next)
		b[k] = v
		return b
	}
	proof := func(k *keys.Private, server, old, new string) string {
		return keys.Encode(k.Sign(auth.MoveKeyMessage(server, old, new)))
	}
	server := e.srv.keys.For(keys.MLDSA87).Fingerprint()
	for name, c := range map[string]struct {
		body   any
		status int
		code   string
	}{
		"to Ed25519":                {e.moveBody(s, ed), 422, "invalid"},
		"no algorithm":              {with("alg", ""), 422, "invalid"},
		"key of another algorithm":  {with("public_key", ed.Public().Encoded()), 400, "bad_key"},
		"no proof":                  {with("proof", ""), 403, "bad_proof"},
		"proof of another key":      {with("proof", proof(stranger, server, s.Fingerprint(), next.Fingerprint())), 403, "bad_proof"},
		"proof for another server":  {with("proof", proof(next, e.srv.Fingerprint(), s.Fingerprint(), next.Fingerprint())), 403, "bad_proof"},
		"proof for another station": {with("proof", proof(next, server, neighbour.Fingerprint(), next.Fingerprint())), 403, "bad_proof"},
		"a key that has joined":     {e.moveBody(s, neighbour.Key), 409, "key_in_use"},
		"unknown field":             {with("name", "x"), 422, "invalid"},
	} {
		if r := do(t, s, "PUT", "/v1/me/key", c.body, c.status); errorCode(r) != c.code {
			t.Errorf("%s: %s", name, r.Body)
		}
	}
	if st, _ := e.store.Station(s.Fingerprint()); st == nil || st.Alg != keys.EdDSA {
		t.Fatalf("a refused move changes nothing: %+v", st)
	}
	// Whoever does not hold the old key cannot move the station
	thief := e.stationWith(keys.EdDSA)
	b, _ := json.Marshal(e.moveBody(s, next))
	if r := do(t, thief, "PUT", "/v1/me/key", b, 401); errorCode(r) != "unknown_key" {
		t.Fatalf("a stranger's request: %s", r.Body)
	}
	// A revoked station stays where it is
	_, _ = e.store.SetStatus(s.Fingerprint(), store.Revoked, e.now)
	if r := do(t, s, "PUT", "/v1/me/key", e.moveBody(s, next), 403); errorCode(r) != "revoked" {
		t.Fatalf("revoked: %s", r.Body)
	}
}

// A waiting station may move: it is approved under its new key.
func TestPendingStationMoves(t *testing.T) {
	e := newEnv(t, nil)
	s := e.stationWith(keys.EdDSA)
	if r, _ := s.Join(nil); r.Status != 201 {
		t.Fatalf("join: %s", r.Body)
	}
	next, _ := keys.Generate(keys.MLDSA87)
	if r, err := s.MoveKey(next); err != nil || r.Status != 200 {
		t.Fatalf("move: %v %s", err, r.Body)
	}
	if st, _ := e.store.Station(next.Fingerprint()); st.Status != store.Pending {
		t.Fatalf("status: %s", st.Status)
	}
}

func TestJoinAlgorithms(t *testing.T) {
	e := newEnv(t, nil)
	s := e.stationWith(keys.MLDSA87)
	for _, alg := range []string{"none", "ML-DSA-44", "ed25519"} {
		if r := do(t, s, "POST", "/v1/join", map[string]any{"alg": alg, "public_key": s.Key.Public().Encoded()},
			422); errorCode(r) != "invalid" {
			t.Errorf("%s: %s", alg, r.Body)
		}
	}
	// Left out it means Ed25519, as before; an ML-DSA-87 key is none
	if r := do(t, s, "POST", "/v1/join", map[string]any{"public_key": s.Key.Public().Encoded()}, 400); errorCode(r) != "bad_key" {
		t.Errorf("without alg: %s", r.Body)
	}
	// A request signed against the server's other key is for another server
	s.ServerKey = e.srv.keys.For(keys.EdDSA).Public()
	if r, _ := s.Join(nil); r.Status != 401 || errorCode(r) != "bad_signature" {
		t.Errorf("signed against the Ed25519 key: %d %s", r.Status, r.Body)
	}
}

// The operator retires Ed25519 in two steps: first nobody new comes with it, then nobody uses it any more, and a
// station that has not moved by then cannot be moved by whoever can forge its signature.
func TestEd25519IsRetired(t *testing.T) {
	e := newEnv(t, nil)
	code := "invitation-code"
	known, late := e.stationWith(keys.EdDSA), e.stationWith(keys.EdDSA)
	for _, s := range []*client.Station{known, late} {
		if r, _ := s.Join(&code); r.Status != 201 {
			t.Fatalf("join: %s", r.Body)
		}
	}
	e.srv.cfg.Signatures.Ed25519 = config.Ed25519Existing
	if r, _ := e.stationWith(keys.EdDSA).Join(&code); r.Status != 403 || errorCode(r) != "signature_retired" {
		t.Fatalf("a new Ed25519 station: %d %s", r.Status, r.Body)
	}
	if r, _ := known.Join(&code); r.Status != 200 {
		t.Fatalf("a known station repeats its join: %d %s", r.Status, r.Body)
	}
	do(t, known, "GET", "/v1/me", nil, 200)
	next, _ := keys.Generate(keys.MLDSA87)
	if r, err := known.MoveKey(next); err != nil || r.Status != 200 {
		t.Fatalf("moving is still possible: %v %s", err, r.Body)
	}

	newcomer := e.stationWith(keys.MLDSA87)
	e.srv.cfg.Signatures.Ed25519 = config.Ed25519Off
	e.now = e.now.Add(time.Second)
	for method, target := range map[string]string{"GET": "/v1/me", "DELETE": "/v1/me", "PUT": "/v1/me/key"} {
		var body any
		if method == "PUT" {
			body = e.moveBody(late, newcomer.Key)
		}
		if r := do(t, late, method, target, body, 403); errorCode(r) != "signature_retired" {
			t.Errorf("%s %s: %s", method, target, r.Body)
		}
	}
	if r, _ := late.Join(&code); r.Status != 403 || errorCode(r) != "signature_retired" {
		t.Errorf("join: %d %s", r.Status, r.Body)
	}
	do(t, known, "GET", "/v1/me", nil, 200)
	if r, _ := newcomer.Join(&code); r.Status != 201 {
		t.Errorf("a new station: %d %s", r.Status, r.Body)
	}
	// Only the key that counts is offered, and it still has the word of the old one for whoever knows that
	info, _ := newcomer.Info()
	if len(info.Keys) != 1 || info.Keys[0].Alg != keys.MLDSA87 || info.Keys[0].Succession == "" || info.PublicKey == "" {
		t.Errorf("server info: %+v", info)
	}
}

// A model somebody changed in the database does not get the second signature; for a station that would need it the
// model does not exist, instead of arriving without one.
func TestModelWithoutSecondSignature(t *testing.T) {
	e := newEnv(t, nil)
	stations := []*client.Station{e.active(), e.active(), e.active()}
	for i, s := range stations {
		do(t, s, "PUT", "/v1/profiles/"+profileA, contributionWith(t, 1+0.01*float64(i)), 200)
	}
	if _, err := e.hub.Combine(e.now, false); err != nil {
		t.Fatal(err)
	}
	_ = e.store.DropModelJWS()
	for _, s := range stations[:2] {
		var ms struct{ Candidate *struct{ JWS string } }
		_ = do(t, s, "GET", "/v1/models?feature_version=1&detector_version=1", nil, 200).JSON(&ms)
		if want := s.Key.Alg() == keys.EdDSA; (ms.Candidate != nil) != want {
			t.Errorf("%s: candidate %+v", s.Key.Alg(), ms.Candidate)
		} else if want {
			do(t, s, "GET", "/v1/models/1", nil, 200)
		} else {
			do(t, s, "GET", "/v1/models/1", nil, 404)
		}
	}
}
