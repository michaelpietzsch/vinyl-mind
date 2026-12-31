// Command probe checks a running Vinyl-Mind server from the outside, the way a station reaches it: through TLS and
// the reverse proxy.
//
//	go run ./tools/probe -url https://vinyl-mind.example.org [-fingerprint SHA256:…] [-invitation CODE [-move]]
//
// Without an invitation it checks the server keys, that unsigned and unknown requests are refused, and the security
// headers. The unknown request is signed with ML-DSA-87 if the server offers it: its header of 6 kB shows that the
// proxy lets such signatures through. With an invitation (one use is enough) it also joins, makes signed requests
// and leaves again, which deletes the station: only this shows that the proxy passes path and body unchanged. With
// -move it joins with an Ed25519 key first and moves to an ML-DSA-87 key, as an older station does.
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/michaelpietzsch/vinyl-mind/internal/client"
	"github.com/michaelpietzsch/vinyl-mind/internal/keys"
)

var failed bool

func check(ok bool, format string, a ...any) {
	mark := "ok  "
	if !ok {
		mark, failed = "FAIL", true
	}
	fmt.Printf("%s %s\n", mark, fmt.Sprintf(format, a...))
}

func main() {
	url := flag.String("url", "", "base URL of the server, e.g. https://vinyl-mind.example.org")
	want := flag.String("fingerprint", "", "expected fingerprint of a server key (either one)")
	invitation := flag.String("invitation", "", "invitation code for a full join, signed requests and leave")
	move := flag.Bool("move", false, "with -invitation: join with an Ed25519 key and move to ML-DSA-87")
	connect := flag.String("connect", "", "connect to this IP address instead of resolving the host name "+
		"(like curl --resolve: TLS still checks the certificate for the host name)")
	flag.Parse()
	if *url == "" {
		flag.Usage()
		os.Exit(2)
	}
	base := strings.TrimRight(*url, "/")
	hc := &http.Client{Timeout: 15 * time.Second}
	if *connect != "" {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		dialer := &net.Dialer{Timeout: 10 * time.Second}
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(*connect, port))
		}
		hc.Transport = tr
	}
	newStation := func(alg string) *client.Station {
		key, err := keys.Generate(alg)
		if err != nil {
			fmt.Println("FAIL", err)
			os.Exit(1)
		}
		return &client.Station{Base: base, Key: key, HTTP: hc, Client: "vinyl-mind-probe/1"}
	}
	alg := keys.MLDSA87
	info, err := newStation(alg).Info()
	if err == nil {
		if _, _, e := info.Key(alg); e != nil {
			alg = keys.EdDSA // a server from before ML-DSA-87
		}
	}
	st := newStation(alg)
	if err == nil {
		info, err = st.Connect()
	}
	if err != nil {
		fmt.Println("FAIL GET /v1/server:", err)
		os.Exit(1)
	}
	check(true, "GET /v1/server: joining by %s, clients %v", info.Join, info.Clients)
	expected := *want == "" || info.Fingerprint == *want
	for _, k := range info.Keys {
		fmt.Printf("     server key %s %s\n", k.Alg, k.Fingerprint)
		expected = expected || k.Fingerprint == *want
		if k.Succession != "" {
			_, next, err := info.Key(k.Alg)
			old, err2 := keys.ParsePublic(keys.EdDSA, info.PublicKey)
			check(err == nil && err2 == nil && keys.VerifySuccession(old, next, k.Succession) == nil,
				"the Ed25519 key vouches for the %s key", k.Alg)
		}
	}
	if *want != "" {
		check(expected, "fingerprint is the expected one")
	}
	skew := time.Since(time.Unix(info.Time, 0))
	check(skew < time.Minute && skew > -time.Minute, "clock difference to the server %s", skew.Round(time.Second))

	resp, err := hc.Get(base + "/v1/server")
	if err == nil {
		resp.Body.Close()
		h := resp.Header
		check(h.Get("X-Content-Type-Options") == "nosniff" && h.Get("Cache-Control") == "no-store",
			"security headers on answers")
		check(strings.Contains(h.Get("Strict-Transport-Security"), "max-age="), "HSTS set by the proxy")
	}
	for path, wantStatus := range map[string]int{"/admin": 403, "/healthz": 404, "/nowhere": 404} {
		if resp, err := hc.Get(base + path); err == nil {
			resp.Body.Close()
			check(resp.StatusCode == wantStatus, "GET %s from outside answers %d (got %d)", path, wantStatus,
				resp.StatusCode)
		}
	}
	if resp, err := hc.Get(base + "/v1/me"); err == nil {
		resp.Body.Close()
		check(resp.StatusCode == 401, "unsigned GET /v1/me is refused (got %d)", resp.StatusCode)
	}
	if r, err := st.Do("GET", "/v1/me", nil, nil); err == nil {
		check(r.Status == 401 && strings.Contains(string(r.Body), "unknown_key"),
			"%s-signed request with an unknown key arrives and is refused (got %d)", alg, r.Status)
	} else {
		check(false, "%s-signed request: %v", alg, err)
	}
	big, _ := http.NewRequest("PUT", base+"/v1/profiles/profile-probe-000000", strings.NewReader(strings.Repeat(" ", 20<<10)))
	if resp, err := hc.Do(big); err == nil {
		resp.Body.Close()
		check(resp.StatusCode == 413, "a 20 KiB body is refused (got %d)", resp.StatusCode)
	}

	if len(info.Clients) > 0 {
		// Refused before the invitation is looked at, so this needs no code and changes nothing on the server
		unlisted := newStation(alg)
		unlisted.Client, unlisted.ServerKey = "not-a-listed-client/0", st.ServerKey
		r, err := unlisted.Join(nil)
		check(err == nil && r.Status == 403 && strings.Contains(string(r.Body), "client_not_accepted"),
			"a client that is not on the list is refused (got %v)", status(r, err))
	}
	if *invitation != "" {
		if *move {
			st = newStation(keys.EdDSA)
			if _, err := st.Connect(); err != nil {
				fmt.Println("FAIL -move:", err)
				os.Exit(1)
			}
		}
		r, err := st.Join(invitation)
		check(err == nil && r != nil && r.Status == 201, "join with the invitation (got %v)", status(r, err))
		if *move {
			next := newStation(keys.MLDSA87).Key
			r, err = st.MoveKey(next)
			check(err == nil && r.Status == 200 && st.Key == next, "move to an ML-DSA-87 key (got %v)", status(r, err))
		}
		r, err = st.Do("GET", "/v1/me?probe=1", nil, nil)
		check(err == nil && r.Status == 200, "signed GET with a query reaches the server unchanged (got %v)",
			status(r, err))
		r, err = st.Do("GET", "/v1/models?feature_version=1&detector_version=1", nil, nil)
		check(err == nil && r.Status == 200, "signed GET /v1/models (got %v)", status(r, err))
		r, err = st.Do("DELETE", "/v1/me", nil, nil)
		check(err == nil && r.Status == 204, "leave again: the station is deleted (got %v)", status(r, err))
	}
	if failed {
		os.Exit(1)
	}
}

func status(r *client.Response, err error) string {
	if err != nil {
		return err.Error()
	}
	if r == nil {
		return "no answer"
	}
	return fmt.Sprintf("%d %s", r.Status, strings.TrimSpace(string(r.Body)))
}
