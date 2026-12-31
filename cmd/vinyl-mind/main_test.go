package main

import (
	"bytes"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/michaelpietzsch/vinyl-mind/internal/config"
	"github.com/michaelpietzsch/vinyl-mind/internal/keys"
	"github.com/michaelpietzsch/vinyl-mind/internal/store"
)

// Closing an account on the website revokes the account's codes and every station that joined with them.
func TestRevokeInvitationStations(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.DatabaseURL = "sqlite://" + filepath.Join(cfg.DataDir, "vm.sqlite")
	a, err := open(cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	defer a.store.Close()
	now := time.Unix(1_790_000_000, 0)
	id, _ := a.store.AddInvitation("code-of-an-account", 3, nil, false, now)
	_, _ = a.store.AddInvitation("another-code", 3, nil, false, now)
	for _, j := range []struct{ fp, code string }{{"fp-a", "code-of-an-account"}, {"fp-b", "code-of-an-account"},
		{"fp-c", "another-code"}} {
		code := j.code
		if _, err := a.store.Join(j.fp, "EdDSA", "pk", &code, false, 0.25, nil, 0, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.revokeInvitationStations(id, true, now); err != nil {
		t.Fatal(err)
	}
	for fp, want := range map[string]string{"fp-a": store.Revoked, "fp-b": store.Revoked, "fp-c": store.Active} {
		if st, _ := a.store.Station(fp); st.Status != want {
			t.Errorf("%s: %s, want %s", fp, st.Status, want)
		}
	}
	invs, _ := a.store.Invitations()
	for _, i := range invs {
		if (i.ID == id) != i.Revoked {
			t.Errorf("invitation %d revoked=%v", i.ID, i.Revoked)
		}
	}
	code := "code-of-an-account"
	if _, err := a.store.Join("fp-d", "EdDSA", "pk", &code, false, 0.25, nil, 0, now); err == nil {
		t.Error("the revoked code must not admit another station")
	}
	if err := a.revokeInvitationStations(999, true, now); err == nil {
		t.Error("an unknown invitation is an error")
	}
}

func TestRevokeAccountCommand(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.DatabaseURL = "sqlite://" + filepath.Join(cfg.DataDir, "vm.sqlite")
	if err := run(cfg, "invite", []string{"-uses", "2", "-json"}); err != nil {
		t.Fatal(err)
	}
	if err := run(cfg, "revoke-account", []string{"-json", "no-such-account-00"}); err != nil {
		t.Fatalf("an account without stations is no error: %v", err)
	}
}

// -keep removes the oldest backups, never the newest and never a file it did not write.
func TestBackupKeep(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.DatabaseURL = "sqlite://" + filepath.Join(cfg.DataDir, "vm.sqlite")
	a, err := open(cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	defer a.store.Close()
	dir := t.TempDir()
	for _, other := range []string{"vor-rollback-20261025-120000.sqlite", "vinyl-mind.sqlite"} {
		if err := os.WriteFile(filepath.Join(dir, other), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)
	for i := range 5 {
		stamp, err := a.backup(dir, now.Add(time.Duration(i)*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if err := pruneBackups(dir, stamp, 3); err != nil {
			t.Fatal(err)
		}
	}
	// a clock that went back: the backup just written stays, the oldest of the others goes
	stamp, err := a.backup(dir, now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := pruneBackups(dir, stamp, 3); err != nil {
		t.Fatal(err)
	}
	var names []string
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		names = append(names, e.Name())
	}
	want := []string{"vinyl-mind-20261025-110000-server-key.pem", "vinyl-mind-20261025-110000.sqlite",
		"vinyl-mind-20261025-150000-server-key.pem", "vinyl-mind-20261025-150000.sqlite",
		"vinyl-mind-20261025-160000-server-key.pem", "vinyl-mind-20261025-160000.sqlite",
		"vinyl-mind.sqlite", "vor-rollback-20261025-120000.sqlite"}
	if !slices.Equal(names, want) {
		t.Errorf("left %v\nwant %v", names, want)
	}
}

// The flag may stand before or after the directory, as with the other commands.
func TestBackupCommand(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.DatabaseURL = "sqlite://" + filepath.Join(cfg.DataDir, "vm.sqlite")
	// Without a database there is nothing to back up, and backup creates none (the third review's A3 note)
	if err := run(cfg, "backup", []string{filepath.Join(t.TempDir(), "backup")}); err == nil {
		t.Fatal("backup of a missing database succeeded")
	}
	st, err := store.Open(cfg.DatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	for _, order := range []string{"flag first", "flag last"} {
		dir := filepath.Join(t.TempDir(), "backup")
		args := []string{"-keep", "1", dir}
		if order == "flag last" {
			args = []string{dir, "-keep", "1"}
		}
		if err := run(cfg, "backup", args); err != nil {
			t.Fatalf("%s: %v", order, err)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 2 {
			t.Errorf("%s: %d files, want 2", order, len(entries))
		}
	}
}

// The first start after the update adds the second key to the key file, and only the first: a file without it, or
// with another one, next to a database that knows its key is an old copy, and a new key would cut the stations off.
func TestCompleteKeys(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.DatabaseURL = "sqlite://" + filepath.Join(cfg.DataDir, "vm.sqlite")
	reopen := func() *app {
		t.Helper()
		a, err := open(cfg, true)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { a.store.Close() })
		return a
	}
	first := reopen().keys.Fingerprint()
	path := cfg.ServerKeyPath()
	whole, _ := os.ReadFile(path)
	block, _ := pem.Decode(whole)
	before := pem.EncodeToMemory(block) // the file as an older version made it
	_ = os.WriteFile(path, before, 0o600)

	a := reopen()
	if a.keys.For(keys.MLDSA87) != nil {
		t.Fatal("a command next to the server must not add a key")
	}
	if err := a.completeKeys(false); err != nil {
		t.Fatal(err)
	}
	ml := a.keys.For(keys.MLDSA87).Fingerprint()
	if a.keys.Fingerprint() != first || a.hub == nil {
		t.Fatalf("the old key changed: %s, was %s", a.keys.Fingerprint(), first)
	}
	if a = reopen(); a.completeKeys(false) != nil || a.keys.For(keys.MLDSA87).Fingerprint() != ml {
		t.Fatal("the next start must find the same key")
	}
	for name, content := range map[string][]byte{"without": before, "with another": whole} {
		_ = os.WriteFile(path, content, 0o600)
		if err := reopen().completeKeys(false); err == nil || !strings.Contains(err.Error(), ml) {
			t.Errorf("%s: %v", name, err)
		}
		if now, _ := os.ReadFile(path); !bytes.Equal(now, content) {
			t.Errorf("%s: the file was changed", name)
		}
	}
	_ = os.WriteFile(path, before, 0o600)
	if a = reopen(); a.completeKeys(true) != nil || a.keys.For(keys.MLDSA87).Fingerprint() == ml {
		t.Fatal("a lost key can be replaced on demand")
	}
	if err := reopen().completeKeys(false); err != nil {
		t.Fatal("and is then the known one:", err)
	}
}
