package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/michaelpietzsch/vinyl-mind/spec"
)

// eachDB runs a test on SQLite and, if VINYL_MIND_TEST_POSTGRES holds a database URL, on PostgreSQL as well, so
// that "PostgreSQL is only configuration" stays true.
func eachDB(t *testing.T, fn func(t *testing.T, s *Store)) {
	t.Run("sqlite", func(t *testing.T) {
		// A space, an umlaut and (where the file system allows it) a question mark in the path, which the SQLite
		// URI must escape
		name := "my data ü?"
		if runtime.GOOS == "windows" {
			name = "my data ü"
		}
		dir := filepath.Join(t.TempDir(), name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		s, err := Open("sqlite://" + filepath.Join(dir, "vm.sqlite"))
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		fn(t, s)
	})
	url := os.Getenv("VINYL_MIND_TEST_POSTGRES")
	if url == "" {
		return
	}
	t.Run("postgres", func(t *testing.T) {
		s, err := Open(url)
		if err != nil {
			t.Fatal(err)
		}
		reset(t, s)
		s.Close()
		if s, err = Open(url); err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		fn(t, s)
	})
}

func reset(t *testing.T, s *Store) {
	for _, tbl := range []string{"access_log", "nonces", "check_reports", "models", "contribution_kinds",
		"contributions", "stations", "former_stations", "events", "invitations", "meta"} {
		if _, err := s.db.Exec("DROP TABLE IF EXISTS " + tbl + " CASCADE"); err != nil {
			t.Fatal(err)
		}
	}
}

var t0 = time.Unix(1_790_000_000, 0)

func contribution(t *testing.T) *spec.Contribution {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "..", "spec", "v1", "examples", "contribution.json"))
	if err != nil {
		t.Fatal(err)
	}
	var c spec.Contribution
	if _, err := spec.Validate(spec.DocContribution, body, &c); err != nil {
		t.Fatal(err)
	}
	return &c
}

func TestJoinAndInvitations(t *testing.T) {
	eachDB(t, func(t *testing.T, s *Store) {
		exp := t0.Add(time.Hour)
		if _, err := s.AddInvitation("code-one", 1, &exp, false, t0); err != nil {
			t.Fatal(err)
		}
		code := "code-one"
		st, err := s.Join("fp-a", "EdDSA", "pk-a", &code, true, 0.25, nil, 0, t0)
		if err != nil || st.Status != Active || st.ApprovedAt == nil || st.Trust != 0.25 {
			t.Fatalf("join with code: %+v %v", st, err)
		}
		again, err := s.Join("fp-a", "EdDSA", "pk-a", &code, true, 0.25, nil, 0, t0)
		if err != nil || again.ID != st.ID {
			t.Fatalf("joining again must return the same station: %+v %v", again, err)
		}
		if _, err := s.Join("fp-b", "EdDSA", "pk-b", &code, true, 0.25, nil, 0, t0); !errors.Is(err, ErrInvitationInvalid) {
			t.Fatalf("used-up code: %v", err)
		}
		other := "code-two"
		if _, err := s.AddInvitation(other, 5, &exp, false, t0); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Join("fp-c", "EdDSA", "pk-c", &other, true, 0.25, nil, 0, t0.Add(2*time.Hour)); !errors.Is(err, ErrInvitationInvalid) {
			t.Fatalf("expired code: %v", err)
		}
		invs, _ := s.Invitations()
		if _, err := s.RevokeInvitation(invs[0].ID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Join("fp-c", "EdDSA", "pk-c", &other, true, 0.25, nil, 0, t0); !errors.Is(err, ErrInvitationInvalid) {
			t.Fatalf("revoked code: %v", err)
		}
		if _, err := s.Join("fp-d", "EdDSA", "pk-d", nil, false, 0.25, nil, 0, t0); !errors.Is(err, ErrInvitationRequired) {
			t.Fatalf("no code where one is required: %v", err)
		}
		p, err := s.Join("fp-d", "EdDSA", "pk-d", nil, true, 0.25, nil, 0, t0)
		if err != nil || p.Status != Pending || p.ApprovedAt != nil {
			t.Fatalf("pending: %+v %v", p, err)
		}
		if ok, _ := s.SetStatus("fp-d", Active, t0); !ok {
			t.Fatal("approve")
		}
		if p, _ = s.Station("fp-d"); p.Status != Active || p.ApprovedAt == nil {
			t.Fatalf("approved: %+v", p)
		}
		if none, err := s.Station("fp-none"); none != nil || err != nil {
			t.Fatalf("unknown station: %v %v", none, err)
		}
	})
}

func TestContributionsReplaceAndCascade(t *testing.T) {
	eachDB(t, func(t *testing.T, s *Store) {
		code := "c"
		_, _ = s.AddInvitation(code, 10, nil, false, t0)
		a, _ := s.Join("fp-a", "EdDSA", "pk-a", &code, true, 0.25, nil, 0, t0)
		c := contribution(t)
		changed, err := s.PutContribution(a.ID, "profile-aaaaaaaaaaaa", c, 2, t0)
		if err != nil || !changed {
			t.Fatalf("first put: %v %v", changed, err)
		}
		first, _ := s.StationContributions(a.ID)
		changed, err = s.PutContribution(a.ID, "profile-aaaaaaaaaaaa", c, 2, t0.Add(time.Minute))
		if err != nil || changed {
			t.Fatalf("unchanged put must not count as a change: %v %v", changed, err)
		}
		same, _ := s.StationContributions(a.ID)
		if same[0].ID != first[0].ID || !same[0].ReceivedAt.After(first[0].ReceivedAt) {
			t.Fatalf("unchanged put keeps the ID and updates the time: %+v", same[0])
		}
		if !same[0].same(c) || same[0].ChainClass != "turntable_interface.mc" {
			t.Fatalf("round trip lost data: %+v", same[0])
		}
		k := c.Kinds["click"]
		k.Coef = append([]float64(nil), k.Coef...)
		k.Coef[1] += 0.5
		c.Kinds["click"] = k
		if changed, _ = s.PutContribution(a.ID, "profile-aaaaaaaaaaaa", c, 2, t0); !changed {
			t.Fatal("changed coefficients must count as a change")
		}
		k = c.Kinds["click"]
		k.Informative = make([]bool, 10)
		c.Kinds["click"] = k
		if changed, _ = s.PutContribution(a.ID, "profile-aaaaaaaaaaaa", c, 2, t0); !changed {
			t.Fatal("a changed mask must count as a change")
		}
		if again, _ := s.StationContributions(a.ID); !again[0].same(c) {
			t.Fatalf("the mask did not survive the round trip: %+v", again[0].Kinds["click"].Informative)
		}
		_, _ = s.PutContribution(a.ID, "profile-bbbbbbbbbbbb", c, 2, t0)
		if _, err := s.PutContribution(a.ID, "profile-cccccccccccc", c, 2, t0); !errors.Is(err, ErrTooManyProfiles) {
			t.Fatalf("third profile over a limit of two: %v", err)
		}
		all, _ := s.ActiveContributions()
		if len(all) != 2 || len(all[0].Kinds) != 2 || all[0].StationFP != "fp-a" {
			t.Fatalf("active contributions: %+v", all)
		}
		if ok, _ := s.DeleteContribution(a.ID, "profile-bbbbbbbbbbbb"); !ok {
			t.Fatal("delete")
		}
		// Revoking deletes contributions; leaving deletes the station itself
		if _, err := s.SetStatus("fp-a", Revoked, t0); err != nil {
			t.Fatal(err)
		}
		if all, _ = s.ActiveContributions(); len(all) != 0 {
			t.Fatalf("revoked station still contributes: %+v", all)
		}
		b, _ := s.Join("fp-b", "EdDSA", "pk-b", &code, true, 0.25, nil, 0, t0)
		_, _ = s.PutContribution(b.ID, "profile-dddddddddddd", c, 2, t0)
		if err := s.Leave(b, t0); err != nil {
			t.Fatal(err)
		}
		var n int
		_ = s.db.QueryRow("SELECT COUNT(*) FROM contribution_kinds").Scan(&n)
		if st, _ := s.Station("fp-b"); st != nil || n != 0 {
			t.Fatalf("leave left data behind: %+v, %d kinds", st, n)
		}
	})
}

func TestNonces(t *testing.T) {
	eachDB(t, func(t *testing.T, s *Store) {
		if ok, err := s.UseNonce("fp", "n1", t0); !ok || err != nil {
			t.Fatalf("first use: %v %v", ok, err)
		}
		if ok, err := s.UseNonce("fp", "n1", t0); ok || err != nil {
			t.Fatalf("replay must be refused: %v %v", ok, err)
		}
		if ok, _ := s.UseNonce("other", "n1", t0); !ok {
			t.Fatal("nonces are per key")
		}
		// Nonces stay a day beyond their expiry, so that a clock that went back cannot revive a forgotten one
		if err := s.Prune(t0.Add(time.Hour), 14); err != nil {
			t.Fatal(err)
		}
		if ok, _ := s.UseNonce("fp", "n1", t0.Add(time.Minute)); ok {
			t.Fatal("a nonce expired an hour ago is still remembered")
		}
		if err := s.Prune(t0.Add(25*time.Hour), 14); err != nil {
			t.Fatal(err)
		}
		if ok, _ := s.UseNonce("fp", "n1", t0.Add(time.Minute)); !ok {
			t.Fatal("pruned nonce")
		}
	})
}

func TestModelsAndReports(t *testing.T) {
	eachDB(t, func(t *testing.T, s *Store) {
		g := Group{FeatureVersion: 1, DetectorVersion: "1", ChainClass: spec.ClassAll}
		build := func(v int64) (Signed, error) {
			b, _ := json.Marshal(map[string]int64{"version": v})
			return Signed{Payload: b, JWS: "jws"}, nil
		}
		v1, err := s.AddModel(g, "h1", "", build, t0)
		if err != nil || v1 != 1 {
			t.Fatalf("first model: %d %v", v1, err)
		}
		v2, _ := s.AddModel(g, "h2", "", build, t0)
		m1, _ := s.Model(v1)
		if m1.Status != Withdrawn || m1.Reason != "superseded" || m1.Payload != `{"version":1}` {
			t.Fatalf("older candidate must be superseded: %+v", m1)
		}
		if h, _ := s.LatestResultHash(g); h != "h2" {
			t.Fatalf("inputs hash: %q", h)
		}
		if ok, _ := s.SetModelStatus(v2, Published, "", t0); !ok {
			t.Fatal("publish")
		}
		latest, _ := s.Latest(g, Published)
		if latest == nil || latest.Version != v2 || latest.PublishedAt == nil {
			t.Fatalf("latest published: %+v", latest)
		}
		if none, _ := s.Latest(Group{FeatureVersion: 1, DetectorVersion: "2", ChainClass: spec.ClassAll},
			Published); none != nil {
			t.Fatal("groups must not mix")
		}
		code := "c"
		_, _ = s.AddInvitation(code, 10, nil, false, t0)
		a, _ := s.Join("fp-a", "EdDSA", "pk-a", &code, true, 0.25, nil, 0, t0)
		r := Report{StationID: a.ID, ProfileID: "p1", ModelVersion: v2, Adopted: true, Verdict: Worse,
			Kinds:      map[string]spec.KindCheck{"click": {LocalErr: 0.1, GlobalErr: 0.2, MasterRecordings: 2}},
			ReceivedAt: t0}
		_ = s.PutReport(r)
		r.Verdict = NotWorse
		if err := s.PutReport(r); err != nil {
			t.Fatal(err)
		}
		rs, _ := s.Reports(v2, 0)
		if len(rs) != 1 || rs[0].Verdict != NotWorse || !rs[0].Adopted || rs[0].Kinds["click"].GlobalErr != 0.2 {
			t.Fatalf("report must be replaced: %+v", rs)
		}
	})
}

func TestAccessLog(t *testing.T) {
	eachDB(t, func(t *testing.T, s *Store) {
		_ = s.LogAccess(AccessEntry{T: t0, Address: "192.0.2.1", Method: "GET", Path: "/v1/server", Status: 200})
		_ = s.LogAccess(AccessEntry{T: t0.Add(20 * 24 * time.Hour), KeyFP: "fp", Method: "PUT", Path: "/v1/x",
			Status: 204})
		if err := s.Prune(t0.Add(20*24*time.Hour), 14); err != nil {
			t.Fatal(err)
		}
		log, _ := s.AccessLog(10)
		if len(log) != 1 || log[0].KeyFP != "fp" || log[0].Address != "" {
			t.Fatalf("access log after pruning: %+v", log)
		}
	})
}

func TestBackupAndStationProfiles(t *testing.T) {
	eachDB(t, func(t *testing.T, s *Store) {
		code := "c"
		_, _ = s.AddInvitation(code, 10, nil, false, t0)
		a, _ := s.Join("fp-a", "EdDSA", "pk-a", &code, true, 0.25, nil, 0, t0)
		_, _ = s.PutContribution(a.ID, "profile-aaaaaaaaaaaa", contribution(t), 2, t0)
		g := Group{FeatureVersion: 1, DetectorVersion: "1", ChainClass: spec.ClassAll}
		v, _ := s.AddModel(g, "h", "", func(int64) (Signed, error) { return Signed{Payload: []byte("{}"), JWS: "jws"}, nil }, t0)
		_ = s.PutReport(Report{StationID: a.ID, ProfileID: "report-only-profile1", ModelVersion: v,
			Kinds: map[string]spec.KindCheck{}, Verdict: NotWorse, ReceivedAt: t0})
		known, err := s.StationProfiles(a.ID)
		if err != nil || len(known) != 2 || !known["report-only-profile1"] {
			t.Fatalf("profiles of a station: %v %v", known, err)
		}
		// The limit counts profiles that only reported
		if _, err := s.PutContribution(a.ID, "profile-bbbbbbbbbbbb", contribution(t), 2, t0); !errors.Is(err, ErrTooManyProfiles) {
			t.Fatalf("a third profile over a limit of two: %v", err)
		}
		if _, err := s.PutContribution(a.ID, "report-only-profile1", contribution(t), 2, t0); err != nil {
			t.Fatalf("a known profile may contribute: %v", err)
		}
		path := filepath.Join(t.TempDir(), "copy.sqlite")
		err = s.Backup(path)
		if s.pg {
			if err == nil {
				t.Fatal("PostgreSQL backups belong to pg_dump")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		c, err := Open("sqlite://" + path)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if st, _ := c.Station("fp-a"); st == nil || st.Profiles != 2 {
			t.Fatalf("the copy must hold the data: %+v", st)
		}
	})
}

// A database written by the first version opens and gains the new columns, with its rows intact.
func TestMigrationFromSchema1(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v1.sqlite")
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	ddl := strings.NewReplacer("{ID}", "INTEGER PRIMARY KEY", "{FLOAT}", "REAL").Replace(schema)
	for _, stmt := range strings.Split(ddl, ";") {
		if strings.TrimSpace(stmt) != "" {
			if _, err := raw.Exec(stmt); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, stmt := range []string{
		"INSERT INTO meta (key, value) VALUES ('schema_version', '1')",
		"INSERT INTO invitations (code_hash, max_uses, uses, created_at) VALUES ('h', 1, 1, 0)",
		"INSERT INTO stations (key_fp, public_key, status, trust, invitation_id, joined_at) VALUES ('fp-old', 'pk', 'active', 1, 1, 0)",
	} {
		if _, err := raw.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	raw.Close()
	s, err := Open("sqlite://" + path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var v string
	_ = s.db.QueryRow("SELECT value FROM meta WHERE key = 'schema_version'").Scan(&v)
	st, err := s.Station("fp-old")
	invs, _ := s.Invitations()
	if v != fmt.Sprint(SchemaVersion) || err != nil || st == nil || st.Account != "" || len(invs) != 1 || invs[0].Bound {
		t.Fatalf("after migration: version %s, station %+v, invitations %+v, %v", v, st, invs, err)
	}
	if len(migrations)+1 != SchemaVersion {
		t.Fatal("SchemaVersion must be the first schema plus the migrations")
	}
}

func TestBoundInvitationsAndAccounts(t *testing.T) {
	eachDB(t, func(t *testing.T, s *Store) {
		_, _ = s.AddInvitation("bound-code", 1, nil, true, t0)
		code := "bound-code"
		if _, err := s.Join("fp-a", "EdDSA", "pk", &code, false, 0.25, nil, 0, t0); !errors.Is(err, ErrBindingRequired) {
			t.Fatalf("bound code without a check: %v", err)
		}
		refuse := func(int64, bool) (string, error) { return "", errors.New("refused") }
		if _, err := s.Join("fp-a", "EdDSA", "pk", &code, false, 0.25, refuse, 0, t0); err == nil {
			t.Fatal("a refusing check must stop the join")
		}
		if invs, _ := s.Invitations(); invs[0].Uses != 0 || !invs[0].Bound {
			t.Fatalf("a refused join must not use the code: %+v", invs[0])
		}
		var seen bool
		accept := func(id int64, bound bool) (string, error) { seen = bound; return "account-0123456789ab", nil }
		st, err := s.Join("fp-a", "EdDSA", "pk", &code, false, 0.25, accept, 0, t0)
		if err != nil || !seen || st.Account != "account-0123456789ab" || st.Status != Active {
			t.Fatalf("bound join: %+v %v", st, err)
		}
		_, _ = s.AddInvitation("second", 5, nil, false, t0)
		other := "second"
		_, _ = s.Join("fp-b", "EdDSA", "pk", &other, false, 0.25, accept, 0, t0)
		_, _ = s.Join("fp-c", "EdDSA", "pk", &other, false, 0.25, nil, 0, t0)
		fps, err := s.RevokeAccount("account-0123456789ab", t0)
		if err != nil || len(fps) != 2 {
			t.Fatalf("revoke account: %v %v", fps, err)
		}
		if c, _ := s.Station("fp-c"); c.Status != Active {
			t.Fatal("a station without that account must stay")
		}
	})
}

func TestStationCounters(t *testing.T) {
	eachDB(t, func(t *testing.T, s *Store) {
		code := "c"
		_, _ = s.AddInvitation(code, 10, nil, false, t0)
		a, _ := s.Join("fp-a", "EdDSA", "pk", &code, false, 0.25, nil, 0, t0)
		c := contribution(t)
		_, _ = s.PutContribution(a.ID, "profile-aaaaaaaaaaaa", c, 16, t0)
		_, _ = s.PutContribution(a.ID, "profile-aaaaaaaaaaaa", c, 16, t0.Add(time.Minute)) // unchanged
		_, _ = s.PutContribution(a.ID, "profile-bbbbbbbbbbbb", c, 16, t0.Add(2*time.Minute))
		st, _ := s.Station("fp-a")
		want := 0
		for _, k := range c.Kinds {
			want += 2 * (k.NReal + k.NFalse)
		}
		if st.Contributions != 2 || st.LastContrib == nil || !st.LastContrib.Equal(t0.Add(2*time.Minute)) ||
			st.Examples != want || st.Reports != 0 || st.Profiles != 2 {
			t.Fatalf("counters: contributions %d, last %v, examples %d (want %d), reports %d, profiles %d",
				st.Contributions, st.LastContrib, st.Examples, want, st.Reports, st.Profiles)
		}
	})
}

func TestDatabaseReadableByOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix permission bits")
	}
	// What looks like a query is part of the file name: the chmod must reach the file SQLite opened
	path := filepath.Join(t.TempDir(), "vm.sqlite?mode=rwc")
	s, err := Open("sqlite://" + path)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = s.AddInvitation("c", 1, nil, false, t0) // writes, so that -wal and -shm exist
	s.Close()
	if s, err = Open("sqlite://" + path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the database is not where the URL says: %v", err)
	}
	for _, f := range []string{path, path + "-wal", path + "-shm"} {
		if info, err := os.Stat(f); err == nil && info.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v, want 0600", filepath.Base(f), info.Mode().Perm())
		}
	}
}

func TestDatabaseSchemaReadsWithoutChanging(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vm.sqlite")
	if _, err := DatabaseSchema("sqlite://" + path); err == nil {
		t.Fatal("a missing database is an error, not a new one")
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("asking for the schema must not create the database")
	}
	s, err := Open("sqlite://" + path)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if v, err := DatabaseSchema("sqlite://" + path); err != nil || v != SchemaVersion {
		t.Fatalf("schema %d %v", v, err)
	}
}

// The second review's A2-5: a key that leaves and comes back keeps trust and age, but may do so only a few times
// a day.
func TestReturnsAreLimited(t *testing.T) {
	eachDB(t, func(t *testing.T, s *Store) {
		code := "c"
		_, _ = s.AddInvitation(code, 100, nil, false, t0)
		// The first join is no return; MaxReturnsPerDay returns are fine, the next one is refused
		for i := 0; i <= MaxReturnsPerDay+1; i++ {
			at := t0.Add(time.Duration(i) * time.Minute)
			st, err := s.Join("fp-x", "EdDSA", "pk-x", &code, true, 0.25, nil, 0, at)
			if i == MaxReturnsPerDay+1 {
				if !errors.Is(err, ErrJoinLimit) {
					t.Fatalf("return %d: %v", i, err)
				}
				break
			}
			if err != nil {
				t.Fatalf("return %d: %v", i, err)
			}
			if err := s.Leave(st, at.Add(30*time.Second)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := s.Join("fp-x", "EdDSA", "pk-x", &code, true, 0.25, nil, 0, t0.Add(25*time.Hour)); err != nil {
			t.Fatalf("the next day: %v", err)
		}
	})
}

// The second review's A2-1: the migration to schema 4 makes an anchor only of a station whose full trust never
// grew automatically, that is, one the operator set.
func TestMigrationPromotesOnlyOperatorTrust(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vm.sqlite")
	if _, err := OpenAsIs("sqlite://" + path); err == nil {
		t.Fatal("opened as is, a missing database is created rather than refused")
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil { // an empty file is an empty SQLite database
		t.Fatal(err)
	}
	s, err := OpenAsIs("sqlite://" + path)
	if err != nil {
		t.Fatal(err)
	}
	// Build a schema-3 database by hand: the first schema and the migrations up to 3
	dialect := strings.NewReplacer("{ID}", "INTEGER PRIMARY KEY", "{FLOAT}", "REAL")
	for _, stmt := range strings.Split(dialect.Replace(schema), ";") {
		if strings.TrimSpace(stmt) != "" {
			if _, err := s.db.Exec(stmt); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, m := range migrations[:2] {
		for _, stmt := range m {
			if _, err := s.db.Exec(dialect.Replace(stmt)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := s.db.Exec("INSERT INTO meta (key, value) VALUES ('schema_version', '3')"); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		fp     string
		trust  float64
		gained any
	}{{"fp-set", 1, nil}, {"fp-grown", 1, ms(t0)}, {"fp-new", 0.25, nil}} {
		if _, err := s.db.Exec(`INSERT INTO stations (key_fp, public_key, status, trust, trust_gained_at, joined_at)
			VALUES (?, ?, 'active', ?, ?, ?)`, row.fp, "pk", row.trust, row.gained, ms(t0)); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	s, err = Open("sqlite://" + path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for fp, want := range map[string]bool{"fp-set": true, "fp-grown": false, "fp-new": false} {
		st, _ := s.Station(fp)
		if st == nil || st.TrustOperator != want {
			t.Errorf("%s: operator %v, want %v", fp, st != nil && st.TrustOperator, want)
		}
	}
}

// A station that moves to a new key stays the same station: trust, account, age and everything it sent hang on it,
// not on the key. The key it left behind is finished.
func TestMoveKey(t *testing.T) {
	eachDB(t, func(t *testing.T, s *Store) {
		code := "code-1"
		_, _ = s.AddInvitation(code, 5, nil, false, t0)
		a, _ := s.Join("fp-a", "EdDSA", "pk-a", &code, true, 0.25, nil, 0, t0)
		b, _ := s.Join("fp-b", "EdDSA", "pk-b", &code, true, 0.25, nil, 0, t0)
		if a.Alg != "EdDSA" || a.JoinedFP != "fp-a" {
			t.Fatalf("a new station: %+v", a)
		}
		_ = s.SetOperatorTrust(a.ID, 1, true)
		c := contribution(t)
		if _, err := s.PutContribution(a.ID, "profile-1", c, 5, t0); err != nil {
			t.Fatal(err)
		}
		a, _ = s.Station("fp-a")
		if err := s.MoveKey(a, "fp-b", "ML-DSA-87", "pk-b", t0); !errors.Is(err, ErrKeyInUse) {
			t.Fatalf("another station's key: %v", err)
		}
		if err := s.MoveKey(a, "fp-new", "ML-DSA-87", "pk-new", t0.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if err := s.MoveKey(a, "fp-newer", "ML-DSA-87", "pk-newer", t0.Add(time.Hour)); !errors.Is(err, ErrKeyInUse) {
			t.Fatalf("a move from a key that is gone: %v", err)
		}
		if old, _ := s.Station("fp-a"); old != nil {
			t.Fatal("the old key must be unknown")
		}
		n, _ := s.Station("fp-new")
		if n == nil || n.ID != a.ID || n.Alg != "ML-DSA-87" || n.PublicKey != "pk-new" || n.JoinedFP != "fp-a" ||
			n.Trust != 1 || !n.TrustOperator || n.Profiles != 1 || !n.JoinedAt.Equal(a.JoinedAt) {
			t.Fatalf("after the move: %+v", n)
		}
		for _, fp := range []string{"fp-a", "fp-new"} {
			if st, err := s.StationByAnyKey(fp); err != nil || st == nil || st.ID != a.ID {
				t.Fatalf("the operator finds it by %s: %+v %v", fp, st, err)
			}
		}
		if _, err := s.Join("fp-a", "EdDSA", "pk-a", &code, true, 0.25, nil, 0, t0); !errors.Is(err, ErrKeyInUse) {
			t.Fatalf("the key left behind joins again: %v", err)
		}
		if err := s.MoveKey(b, "fp-a", "ML-DSA-87", "pk-a", t0); !errors.Is(err, ErrKeyInUse) {
			t.Fatalf("a move to a key left behind: %v", err)
		}
		_ = s.Leave(n, t0.Add(2*time.Hour))
		if err := s.MoveKey(b, "fp-new", "ML-DSA-87", "pk-new", t0); !errors.Is(err, ErrKeyInUse) {
			t.Fatalf("a move to the key of a station that left: %v", err)
		}
	})
}
