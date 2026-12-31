// Package api is the HTTP interface: the station endpoints under /v1 (docs/api.md) and the read-only overview for
// the operator under /admin.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/michaelpietzsch/vinyl-mind/internal/auth"
	"github.com/michaelpietzsch/vinyl-mind/internal/config"
	"github.com/michaelpietzsch/vinyl-mind/internal/hub"
	"github.com/michaelpietzsch/vinyl-mind/internal/keys"
	"github.com/michaelpietzsch/vinyl-mind/internal/ratelimit"
	"github.com/michaelpietzsch/vinyl-mind/internal/store"
	"github.com/michaelpietzsch/vinyl-mind/spec"
)

// Server holds what the handlers need.
type Server struct {
	cfg        config.Config
	store      *store.Store
	keys       *keys.Server
	hub        *hub.Hub
	version    string
	now        func() time.Time
	log        *slog.Logger
	perStation *ratelimit.Limiter
	perAddress *ratelimit.Limiter
	joins      *ratelimit.Limiter
	adminFails *ratelimit.Limiter

	// Refused requests of unknown senders are counted here and written to the access log in one line per
	// address and answer (Flush), so that a flood of them costs memory bounded by maxRefused, not disk
	refusedMu sync.Mutex
	refused   map[string]*refused
	writes    sync.WaitGroup // writes of full counters started off the request path; Flush waits for them
}

type refused struct {
	entry store.AccessEntry
	n     int
}

const maxRefused = 10_000

// New returns the server. now may be nil (the wall clock); tests pass their own.
func New(cfg config.Config, st *store.Store, ks *keys.Server, h *hub.Hub, version string,
	now func() time.Time, log *slog.Logger) *Server {
	if now == nil {
		now = time.Now
	}
	if log == nil {
		log = slog.Default()
	}
	return &Server{
		cfg: cfg, store: st, keys: ks, hub: h, version: version, now: now, log: log,
		perStation: ratelimit.New(cfg.StationRequestsPerMin, time.Minute),
		perAddress: ratelimit.New(cfg.AddressRequestsPerMin, time.Minute),
		joins:      ratelimit.New(cfg.JoinsPerHour, time.Hour),
		adminFails: ratelimit.New(10, 10*time.Minute),
		refused:    map[string]*refused{},
	}
}

// Fingerprint is the fingerprint of the server's Ed25519 key.
func (s *Server) Fingerprint() string { return s.keys.Fingerprint() }

// fp is the fingerprint of the server's key that goes with a station key of this algorithm.
func (s *Server) fp(alg string) string { return s.keys.For(alg).Fingerprint() }

// Handler returns the routes with access log and the per-address limit around them.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /v1/server", s.serverInfo)
	mux.HandleFunc("POST /v1/join", s.join)
	mux.Handle("GET /v1/me", s.signed(s.me, true))
	mux.Handle("DELETE /v1/me", s.signed(s.leave, true))
	mux.Handle("PUT /v1/me/key", s.signed(s.moveKey, true))
	mux.Handle("PUT /v1/profiles/{profile}", s.signed(s.putContribution, false))
	mux.Handle("DELETE /v1/profiles/{profile}", s.signed(s.deleteContribution, false))
	mux.Handle("PUT /v1/profiles/{profile}/checks/{version}", s.signed(s.putReport, false))
	mux.Handle("GET /v1/models", s.signed(s.models, false))
	mux.Handle("GET /v1/models/{version}", s.signed(s.model, false))
	mux.HandleFunc("GET /admin", s.admin)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "no such endpoint")
	})
	return s.accessLog(securityHeaders(s.limitAddress(mux)))
}

// securityHeaders sets what every answer carries. The API is not meant for browsers: nothing may be framed,
// sniffed, cached or loaded from elsewhere. HSTS belongs to the TLS-terminating proxy.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// ─── Plumbing ──────────────────────────────────────────────────────────────

type ctxKey struct{}

// reqInfo carries what the access log learns while the request runs.
type reqInfo struct {
	addr  netip.Addr
	keyFP string
}

// limitKey is what the address limits count on: the address, or for IPv6 its /64, since one subscriber has a
// whole /64 and could otherwise start afresh with every address.
func limitKey(a netip.Addr) string {
	if a.Is6() && !a.Is4In6() {
		return netip.PrefixFrom(a, 64).Masked().String()
	}
	return a.String()
}

func info(r *http.Request) *reqInfo {
	if ri, ok := r.Context().Value(ctxKey{}).(*reqInfo); ok {
		return ri
	}
	return &reqInfo{}
}

type statusWriter struct {
	http.ResponseWriter
	status int
	code   string // the error code of the answer, for the access log
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr, err := s.clientAddr(r)
		if err != nil {
			// A forwarded entry that is no address: refusing is safer than guessing who sent the request
			writeError(w, http.StatusBadRequest, "bad_forwarded", "X-Forwarded-For is malformed")
			return
		}
		ri := &reqInfo{addr: addr}
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r.WithContext(context.WithValue(r.Context(), ctxKey{}, ri)))
		if r.URL.Path == "/healthz" {
			return // the proxy's health checks would drown everything else
		}
		address := ""
		if ri.addr.IsValid() {
			address = ri.addr.String()
		}
		// The query is left out: it says nothing about abuse and only adds data. The path is kept as it came
		// over the wire, so that no byte in it can pretend to be another line in a terminal. Requests without a
		// verified key are counted, not listed: nobody without a key can make the server write a line.
		e := store.AccessEntry{T: s.now(), Address: address, KeyFP: ri.keyFP, Method: r.Method,
			Path: r.URL.EscapedPath(), Status: sw.status, Code: sw.code}
		if ri.keyFP == "" {
			s.countRefused(e, limitKey(ri.addr))
			return
		}
		if err := s.store.LogAccess(e); err != nil {
			s.log.Error("access log", "err", err)
		}
	})
}

// countRefused remembers a request of an unknown sender; Flush writes the counts, one line per address (an
// IPv6 /64 counts as one) and answer. When the table is full, it is handed to a writer in the background: no
// request waits for the database because of it.
func (s *Server) countRefused(e store.AccessEntry, key string) {
	s.refusedMu.Lock()
	defer s.refusedMu.Unlock()
	k := key + "|" + strconv.Itoa(e.Status) + "|" + e.Code
	c := s.refused[k]
	if c == nil {
		if len(s.refused) >= maxRefused {
			entries := s.takeLocked()
			s.writes.Add(1)
			go func() {
				defer s.writes.Done()
				s.write(entries)
			}()
		}
		e.Address, e.Method, e.Path = key, "*", "*"
		c = &refused{entry: e}
		s.refused[k] = c
	}
	c.n++
}

// Flush writes the counts of requests without a verified key to the access log. The server calls it regularly
// and when it shuts down.
func (s *Server) Flush() {
	s.refusedMu.Lock()
	entries := s.takeLocked()
	s.refusedMu.Unlock()
	s.write(entries)
	s.writes.Wait()
}

func (s *Server) takeLocked() []store.AccessEntry {
	entries := make([]store.AccessEntry, 0, len(s.refused))
	for k, c := range s.refused {
		e := c.entry
		e.N = c.n
		entries = append(entries, e)
		delete(s.refused, k)
	}
	return entries
}

func (s *Server) write(entries []store.AccessEntry) {
	if len(entries) == 0 {
		return
	}
	if err := s.store.LogAccesses(entries); err != nil {
		s.log.Error("access log", "err", err)
	}
}

func (s *Server) limitAddress(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" && !s.perAddress.Allow(limitKey(info(r).addr), s.now()) {
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many requests from this address")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// clientAddr is the peer address, or the client address a trusted reverse proxy reports: the rightmost entry of
// X-Forwarded-For that is not itself a trusted proxy. Entries further left could be written by the client. An
// entry that is no address at all is an error: the request is refused rather than counted on the proxy.
func (s *Server) clientAddr(r *http.Request) (netip.Addr, error) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, nil
	}
	peer = peer.Unmap()
	if !s.cfg.TrustedProxy(peer) {
		return peer, nil
	}
	forwarded := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
	if strings.TrimSpace(forwarded) == "" {
		return peer, nil // the proxy's own request, such as a health check
	}
	hops := strings.Split(forwarded, ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			return netip.Addr{}, fmt.Errorf("x-forwarded-for: %q is not an address", hops[i])
		}
		if a = a.Unmap(); !s.cfg.TrustedProxy(a) {
			return a, nil
		}
	}
	return peer, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	if sw, ok := w.(*statusWriter); ok {
		sw.code = code
	}
	writeJSON(w, status, map[string]string{"error": code, "message": msg})
}

func (s *Server) internal(w http.ResponseWriter, err error) {
	s.log.Error("request failed", "err", err)
	writeError(w, http.StatusInternalServerError, "internal", "internal error")
}

// readBody reads at most spec.MaxBody bytes; a larger body is refused before it is parsed.
func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	// A body must announce its length: an oversized one is then refused before it is read, also when the request
	// did not come through a proxy that checks it. Every client sends small documents of known length.
	if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch {
		if r.ContentLength < 0 {
			writeError(w, http.StatusLengthRequired, "length_required", "a body needs a Content-Length")
			return nil, false
		}
		// Only plain JSON is read: what the signature covers is what is parsed, without any transformation
		if ct := r.Header.Get("Content-Type"); ct != "" {
			if mt, _, err := mime.ParseMediaType(ct); err != nil || mt != "application/json" {
				writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type",
					"the body must be application/json")
				return nil, false
			}
		}
		if ce := r.Header.Get("Content-Encoding"); ce != "" && ce != "identity" {
			writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "the body must not be encoded")
			return nil, false
		}
	}
	if r.ContentLength > spec.MaxBody {
		writeError(w, http.StatusRequestEntityTooLarge, "too_large", "body larger than the server accepts")
		return nil, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, spec.MaxBody))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "too_large", "body larger than the server accepts")
		return nil, false
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_body", "body could not be read")
		return nil, false
	}
	return body, true
}

type stationHandler func(w http.ResponseWriter, r *http.Request, st *store.Station, body []byte)

// signed checks the request signature (spec/signing.md) before the handler runs. Pending stations, and clients
// the server no longer accepts, may only ask for their status, move to a new key and leave.
func (s *Server) signed(h stationHandler, allowPending bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := readBody(w, r)
		if !ok {
			return
		}
		now := s.now()
		sig, err := auth.Parse(r.Header, now, s.cfg.ClockSkew())
		if err != nil {
			authError(w, err)
			return
		}
		st, err := s.store.Station(sig.KeyFP)
		if err != nil {
			s.internal(w, err)
			return
		}
		if st == nil {
			writeError(w, http.StatusUnauthorized, "unknown_key", "this key has not joined")
			return
		}
		if st.Alg == keys.EdDSA && !s.cfg.Signatures.AcceptsEd25519(false) {
			ed25519Retired(w)
			return
		}
		if err := sig.Verify(st.Alg, st.PublicKey, s.fp(st.Alg), r.Method, r.RequestURI, body); err != nil {
			s.log.Warn("signature refused", "station", st.KeyFP, "address", info(r).addr, "err", err)
			authError(w, err)
			return
		}
		info(r).keyFP = st.KeyFP
		// The nonce comes before the station's rate limit: a replayed request (which only its first sender could
		// have made) must not use up the station's own quota. Kept until the timestamp is stale anyway; after
		// that the age check refuses a replay.
		fresh, err := s.store.UseNonce(st.KeyFP, sig.Nonce, sig.Time.Add(s.cfg.ClockSkew()+time.Minute))
		if err != nil {
			s.internal(w, err)
			return
		}
		if !fresh {
			s.log.Warn("replay refused", "station", st.KeyFP, "address", info(r).addr)
			writeError(w, http.StatusUnauthorized, "replayed", "nonce already used")
			return
		}
		if !s.perStation.Allow(st.KeyFP, now) {
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many requests from this station")
			return
		}
		switch {
		case st.Status == store.Revoked:
			writeError(w, http.StatusForbidden, "revoked", "this station's key has been revoked")
			return
		case st.Status == store.Pending && !allowPending:
			writeError(w, http.StatusForbidden, "pending", "this station waits for approval by the operator")
			return
		}
		// Status, the key and leaving stay open to a client the server no longer accepts, so it can tell its user to update
		if !allowPending && !s.clientAccepted(w, r) {
			return
		}
		if err := s.store.Touch(st.ID, now); err != nil {
			s.internal(w, err)
			return
		}
		h(w, r, st, body)
	})
}

var clientRE = regexp.MustCompile(`^[a-z0-9-]{1,32}/[0-9A-Za-z][0-9A-Za-z.+_-]{0,31}$`)

// clientAccepted checks the client header against the configured list and answers 403 if it is missing or not
// accepted.
func (s *Server) clientAccepted(w http.ResponseWriter, r *http.Request) bool {
	c := r.Header.Get(auth.HClient)
	if !clientRE.MatchString(c) {
		writeError(w, http.StatusBadRequest, "bad_client", "the Vinyl-Mind-Client header must be \"name/version\"")
		return false
	}
	if !s.cfg.Clients.AcceptsClient(c) {
		writeError(w, http.StatusForbidden, "client_not_accepted",
			"this server does not accept "+c+"; please update the software")
		return false
	}
	return true
}

// ed25519Retired answers whoever still signs with Ed25519 when the operator no longer accepts it.
func ed25519Retired(w http.ResponseWriter) {
	writeError(w, http.StatusForbidden, "signature_retired",
		"this server no longer accepts Ed25519 keys; please update the software and connect again")
}

func authError(w http.ResponseWriter, err error) {
	var ae *auth.Error
	if errors.As(err, &ae) {
		writeError(w, ae.Status, ae.Code, ae.Message)
		return
	}
	writeError(w, http.StatusUnauthorized, "bad_signature", err.Error())
}

func specError(w http.ResponseWriter, err error) bool {
	var se *spec.Error
	if errors.As(err, &se) {
		writeError(w, http.StatusUnprocessableEntity, "invalid", se.Msg)
		return true
	}
	return false
}

func unix(t *time.Time) *int64 {
	if t == nil {
		return nil
	}
	v := t.Unix()
	return &v
}

// ─── Public endpoints ──────────────────────────────────────────────────────

func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	_, _ = io.WriteString(w, "ok\n")
}

func (s *Server) serverInfo(w http.ResponseWriter, _ *http.Request) {
	// public_key and fingerprint are what stations of protocol version 1 read. keys lists what the server signs
	// with, and which station keys it accepts: a station takes the strongest it knows
	ed := s.keys.For(keys.EdDSA)
	offered := []map[string]any{}
	for _, k := range s.keys.All() {
		if k.Alg() == keys.EdDSA && !s.cfg.Signatures.AcceptsEd25519(false) {
			continue
		}
		e := map[string]any{"alg": k.Alg(), "public_key": k.Public().Encoded(), "fingerprint": k.Fingerprint()}
		if k != ed {
			e["succession"] = s.keys.Succession()
		}
		offered = append(offered, e)
	}
	answer := map[string]any{
		"name": "vinyl-mind", "version": s.version,
		"public_key": ed.Public().Encoded(), "fingerprint": ed.Fingerprint(), "keys": offered,
		"join": s.cfg.JoinMode, "feature_versions": s.cfg.FeatureVersions,
		// Empty lists: every client and detector version is accepted
		"clients": orEmpty(s.cfg.Clients.Allowed), "detector_versions": orEmpty(s.cfg.Clients.DetectorVersions),
		// Lets a station notice a wrong clock before its signed requests are refused as stale
		"time":   s.now().Unix(),
		"limits": map[string]int{"max_body": spec.MaxBody, "max_profiles": s.cfg.MaxProfilesPerStation},
	}
	if s.cfg.Accounts.ConnectURL != "" {
		answer["connect_url"] = s.cfg.Accounts.ConnectURL
	}
	writeJSON(w, http.StatusOK, answer)
}

func orEmpty(xs []string) []string {
	if xs == nil {
		return []string{}
	}
	return xs
}
