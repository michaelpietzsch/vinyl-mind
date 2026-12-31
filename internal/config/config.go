// Package config reads the configuration: an optional TOML file for behaviour, environment variables for what
// differs per deployment (paths, database URL, admin token). The container image stays the same for every operator,
// and nothing here names a host or a domain: anyone can run an instance.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/michaelpietzsch/vinyl-mind/internal/keys"
)

// Aggregation controls how contributions are combined (docs/aggregation.md).
type Aggregation struct {
	Method           string  `toml:"method"`             // "trimmed_mean" or "median"
	Trim             float64 `toml:"trim"`               // share of the weight cut off at each end, per coefficient
	ManualWeight     float64 `toml:"manual_weight"`      // as on the station: a judgement by hand counts five times
	MaxEstError      float64 `toml:"max_est_error"`      // the station's MAX_EST_ERROR: worse self-checks are left out
	MaxStationShare  float64 `toml:"max_station_share"`  // cap of a fully trusted station's share in the mean
	MinProfiles      int     `toml:"min_profiles"`       // per kind, before a model is built at all
	MinStations      int     `toml:"min_stations"`       // so that one station with several profiles cannot publish
	MinClassProfiles int     `toml:"min_class_profiles"` // before a chain class gets a model of its own
	TrustStart       float64 `toml:"trust_start"`
	TrustMin         float64 `toml:"trust_min"`
	TrustStep        float64 `toml:"trust_step"`        // gained per day with consistent contributions or reports
	TrustAutoMax     float64 `toml:"trust_auto_max"`    // automatic gains stop here; the full level is the operator's to give
	TrustPenalty     float64 `toml:"trust_penalty"`     // lost per day with a changed contribution far from the reference
	ConsistencyK     float64 `toml:"consistency_k"`     // the band around the reference: k robust spreads
	ConsistencyFloor float64 `toml:"consistency_floor"` // the least spread the band is built from (coefficient units)
	MaxEvidence      float64 `toml:"max_evidence"`      // cap of the weighted examples one profile can claim (a station: twice)
	NewcomerTrust    float64 `toml:"newcomer_trust"`    // stations below this trust count as new (default: full trust)
	NewcomerShare    float64 `toml:"newcomer_share"`    // all new stations together, at most this share of the mean
}

// Publication controls when candidates are published and models withdrawn.
type Publication struct {
	Auto              bool    `toml:"auto"`                // by check reports; otherwise only by the operator
	MinReports        int     `toml:"min_reports"`         // reporting profiles before a decision
	MinReportStations int     `toml:"min_report_stations"` // distinct stations among them before publishing
	Tolerance         float64 `toml:"tolerance"`           // how much worse than local still counts as not worse
	CombineIntervalS  int     `toml:"combine_interval_s"`  // background combining; 0 = only by command
	MinVoteAgeDays    int     `toml:"min_vote_age_days"`   // a station votes on models only after this many days
	ReviewHours       int     `toml:"review_hours"`        // a candidate is neither published nor replaced before this age
}

// Clients lists the client software and detector versions that may take part. This keeps out versions whose
// features or formats the hub cannot combine; it is not proof of a genuine client, since any program can send any
// name. Empty lists accept everything (development, tests).
type Clients struct {
	Allowed          []string `toml:"allowed"`           // "name/version", or "name/prefix*", e.g. "vinyl-check/1.2.*"
	DetectorVersions []string `toml:"detector_versions"` // exact versions
}

// "name/*" accepts every version of a client, "name/1.2.*" a range, "name/1.2.0" one version
var clientPattern = regexp.MustCompile(`^[a-z0-9-]{1,32}/(\*|[0-9A-Za-z][0-9A-Za-z.+_-]{0,31}\*?)$`)

// AcceptsClient reports whether a client "name/version" is allowed.
func (c Clients) AcceptsClient(client string) bool {
	if len(c.Allowed) == 0 {
		return true
	}
	for _, a := range c.Allowed {
		if prefix, ok := strings.CutSuffix(a, "*"); ok {
			if strings.HasPrefix(client, prefix) {
				return true
			}
		} else if client == a {
			return true
		}
	}
	return false
}

// AcceptsDetector reports whether a detector version is allowed.
func (c Clients) AcceptsDetector(version string) bool {
	return len(c.DetectorVersions) == 0 || slices.Contains(c.DetectorVersions, version)
}

// Accounts ties the hub to an account service that hands out invitations (docs/connect.md). The hub makes no
// connection to it: it names the address to stations and checks the bindings the service signs.
type Accounts struct {
	ConnectURL  string   `toml:"connect_url"`  // where stations connect by signing in; empty: no account service
	BindingKeys []string `toml:"binding_keys"` // public keys (base64url, Ed25519 or ML-DSA-87) whose bindings are accepted
	// Audience is this hub's canonical URL (for example "https://hub.example.org"). A binding that names a hub
	// (aud) is accepted only if it names this one; without an audience such bindings are refused. With
	// AudienceRequired every binding must name the hub, once every account service does.
	Audience         string `toml:"audience"`
	AudienceRequired bool   `toml:"audience_required"`
}

// Signatures says what still counts of Ed25519, the algorithm of protocol version 1. ML-DSA-87 is always accepted.
type Signatures struct {
	Ed25519 string `toml:"ed25519"`
}

// The values of Signatures.Ed25519.
const (
	Ed25519On       = "on"       // stations join with it and use it
	Ed25519Existing = "existing" // stations that have such a key use it, or move to ML-DSA-87; none joins with one
	Ed25519Off      = "off"      // nothing signed with it is accepted: those stations have to connect again
)

// AcceptsEd25519 reports whether a station's Ed25519 signature counts, for a new station or a known one.
func (s Signatures) AcceptsEd25519(joining bool) bool {
	return s.Ed25519 == Ed25519On || s.Ed25519 == Ed25519Existing && !joining
}

// Config is the whole configuration.
type Config struct {
	DataDir               string   `toml:"-"`
	DatabaseURL           string   `toml:"database_url"` // default: SQLite file in the data directory
	AdminToken            string   `toml:"-"`            // only from the environment; no token, no overview
	Listen                string   `toml:"listen"`
	JoinMode              string   `toml:"join_mode"` // "approval": without invitation, wait; "invitation": required
	ClockSkewS            int      `toml:"clock_skew_s"`
	StationRequestsPerMin int      `toml:"station_requests_per_min"`
	AddressRequestsPerMin int      `toml:"address_requests_per_min"`
	JoinsPerHour          int      `toml:"joins_per_hour"` // per address, against many fake stations
	JoinsPerDay           int      `toml:"joins_per_day"`  // new stations per day in total, whatever the source
	AccessLogDays         int      `toml:"access_log_days"`
	MaxProfilesPerStation int      `toml:"max_profiles_per_station"`
	FeatureVersions       []int    `toml:"feature_versions"`
	TrustedProxies        []string `toml:"trusted_proxies"` // whose X-Forwarded-For is believed

	Aggregation Aggregation `toml:"aggregation"`
	Publication Publication `toml:"publication"`
	Clients     Clients     `toml:"clients"`
	Accounts    Accounts    `toml:"accounts"`
	Signatures  Signatures  `toml:"signatures"`

	proxies     []netip.Prefix
	bindingKeys map[string]*keys.Public
}

// Default is the configuration without file and environment.
func Default() Config {
	return Config{
		DataDir: "data", Listen: ":8080", JoinMode: "approval", ClockSkewS: 300,
		StationRequestsPerMin: 60, AddressRequestsPerMin: 120, JoinsPerHour: 10, JoinsPerDay: 20, AccessLogDays: 14,
		MaxProfilesPerStation: 16, FeatureVersions: []int{1},
		Aggregation: Aggregation{
			Method: "trimmed_mean", Trim: 0.2, ManualWeight: 5, MaxEstError: 0.30, MaxStationShare: 0.25,
			MinProfiles: 3, MinStations: 2, MinClassProfiles: 5,
			TrustStart: 0.25, TrustMin: 0.05, TrustStep: 0.1, TrustAutoMax: 0.9, TrustPenalty: 0.15,
			ConsistencyK: 3, ConsistencyFloor: 0.25, MaxEvidence: 5000, NewcomerTrust: 1, NewcomerShare: 0.2,
		},
		Publication: Publication{Auto: true, MinReports: 3, MinReportStations: 2, Tolerance: 0.01,
			CombineIntervalS: 3600, MinVoteAgeDays: 7, ReviewHours: 48},
		Signatures: Signatures{Ed25519: Ed25519On},
	}
}

// Load reads the TOML file (path, or VINYL_MIND_CONFIG, or config.toml in the data directory if it exists) and the
// environment. Unknown keys are an error, so a typo does not silently fall back to a default.
func Load(path string) (Config, error) {
	c := Default()
	if d := os.Getenv("VINYL_MIND_DATA_DIR"); d != "" {
		c.DataDir = d
	}
	explicit := path != "" || os.Getenv("VINYL_MIND_CONFIG") != ""
	if path == "" {
		path = os.Getenv("VINYL_MIND_CONFIG")
	}
	if path == "" {
		path = filepath.Join(c.DataDir, "config.toml")
	}
	if _, err := os.Stat(path); err == nil {
		md, err := toml.DecodeFile(path, &c)
		if err != nil {
			return c, fmt.Errorf("%s: %w", path, err)
		}
		if und := md.Undecoded(); len(und) > 0 {
			keys := make([]string, len(und))
			for i, k := range und {
				keys[i] = k.String()
			}
			return c, fmt.Errorf("%s: unknown setting(s): %s", path, strings.Join(keys, ", "))
		}
	} else if explicit {
		return c, fmt.Errorf("configuration file: %w", err)
	}
	if v := os.Getenv("VINYL_MIND_DATABASE_URL"); v != "" {
		c.DatabaseURL = v
	}
	if v := os.Getenv("VINYL_MIND_LISTEN"); v != "" {
		c.Listen = v
	}
	c.AdminToken = os.Getenv("VINYL_MIND_ADMIN_TOKEN")
	return c, c.Check()
}

// Check validates the values and prepares derived ones.
func (c *Config) Check() error {
	a, p := c.Aggregation, c.Publication
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if c.JoinMode != "approval" && c.JoinMode != "invitation" {
		bad("join_mode must be \"approval\" or \"invitation\", not %q", c.JoinMode)
	}
	if a.Method != "trimmed_mean" && a.Method != "median" {
		bad("aggregation.method must be \"trimmed_mean\" or \"median\", not %q", a.Method)
	}
	if a.Trim < 0 || a.Trim >= 0.5 {
		bad("aggregation.trim must be in [0, 0.5)")
	}
	if a.MaxStationShare <= 0 || a.MaxStationShare > 1 {
		bad("aggregation.max_station_share must be in (0, 1]")
	}
	if a.TrustMin <= 0 || a.TrustStart < a.TrustMin || a.TrustStart > 1 {
		bad("aggregation: need 0 < trust_min <= trust_start <= 1")
	}
	if a.TrustAutoMax < a.TrustStart || a.TrustAutoMax >= a.NewcomerTrust {
		bad("aggregation: need trust_start <= trust_auto_max < newcomer_trust (automatic trust never reaches the full level)")
	}
	if a.ConsistencyK <= 0 || a.ConsistencyFloor <= 0 {
		bad("aggregation: consistency_k and consistency_floor must be positive")
	}
	if a.MinProfiles < 1 || a.MinStations < 1 || a.MinClassProfiles < a.MinProfiles {
		bad("aggregation: need min_profiles, min_stations >= 1 and min_class_profiles >= min_profiles")
	}
	if a.MaxEvidence <= 0 || a.NewcomerTrust <= 0 || a.NewcomerTrust > 1 || a.NewcomerShare <= 0 ||
		a.NewcomerShare >= 1 {
		bad("aggregation: need max_evidence > 0, 0 < newcomer_trust <= 1 and 0 < newcomer_share < 1")
	}
	if p.MinVoteAgeDays < 0 || p.ReviewHours < 0 || c.JoinsPerDay < 1 {
		bad("need publication.min_vote_age_days >= 0, publication.review_hours >= 0 and joins_per_day >= 1")
	}
	if p.MinReports < 1 || p.MinReportStations < 1 {
		bad("publication: min_reports and min_report_stations must be at least 1")
	}
	if c.AdminToken != "" && len(c.AdminToken) < 32 {
		bad("VINYL_MIND_ADMIN_TOKEN must have at least 32 characters (for example: openssl rand -base64 32)")
	}
	for _, a := range c.Clients.Allowed {
		if !clientPattern.MatchString(a) {
			bad("clients.allowed: %q is not \"name/version\" or \"name/prefix*\"", a)
		}
	}
	if u := c.Accounts.ConnectURL; u != "" {
		p, err := url.Parse(u)
		if err != nil || p.Scheme != "https" || p.Host == "" || p.User != nil || p.Fragment != "" || p.RawQuery != "" {
			bad("accounts.connect_url must be an https URL without user, query or fragment, not %q", u)
		}
	}
	if u := c.Accounts.Audience; u != "" {
		p, err := url.Parse(u)
		if err != nil || p.Scheme != "https" || p.Host == "" || p.User != nil || p.Path != "" || p.RawQuery != "" ||
			p.Fragment != "" || strings.ToLower(u) != u {
			bad("accounts.audience must be this hub's canonical URL (https, lower case, no path), not %q", u)
		}
	} else if c.Accounts.AudienceRequired {
		bad("accounts.audience_required needs accounts.audience")
	}
	if s := c.Signatures.Ed25519; s != Ed25519On && s != Ed25519Existing && s != Ed25519Off {
		bad("signatures.ed25519 must be \"on\", \"existing\" or \"off\", not %q", s)
	}
	c.bindingKeys = map[string]*keys.Public{}
	for i, k := range c.Accounts.BindingKeys {
		pub, err := keys.ParseAnyPublic(k)
		if err != nil {
			// Not the value: a private key pasted here by mistake must not end up in the log
			bad("accounts.binding_keys: entry %d (%d characters) is not an Ed25519 or ML-DSA-87 public key in base64url",
				i+1, len(k))
			continue
		}
		c.bindingKeys[pub.Fingerprint()] = pub
	}
	if c.ClockSkewS < 30 {
		bad("clock_skew_s must be at least 30")
	}
	c.proxies = nil
	for _, s := range c.TrustedProxies {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			if addr, err2 := netip.ParseAddr(s); err2 == nil {
				pfx = netip.PrefixFrom(addr, addr.BitLen())
			} else {
				bad("trusted_proxies: %q is neither an address nor a prefix", s)
				continue
			}
		}
		c.proxies = append(c.proxies, pfx.Masked())
	}
	return errors.Join(errs...)
}

// BindingKeys are the accepted keys of account services, by fingerprint (filled by Check).
func (c *Config) BindingKeys() map[string]*keys.Public { return c.bindingKeys }

// DBURL is the database URL, by default a SQLite file in the data directory.
func (c *Config) DBURL() string {
	if c.DatabaseURL != "" {
		return c.DatabaseURL
	}
	return "sqlite://" + filepath.Join(c.DataDir, "vinyl-mind.sqlite")
}

// ServerKeyPath is where the server's signing keys live.
func (c *Config) ServerKeyPath() string { return filepath.Join(c.DataDir, "server-key.pem") }

// ClockSkew is the accepted difference between a request's timestamp and the server clock.
func (c *Config) ClockSkew() time.Duration { return time.Duration(c.ClockSkewS) * time.Second }

// TrustedProxy reports whether a peer address belongs to a configured reverse proxy.
func (c *Config) TrustedProxy(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range c.proxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
