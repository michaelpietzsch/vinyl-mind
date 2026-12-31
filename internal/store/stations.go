package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"math"
	"time"
)

// Station status values.
const (
	Pending = "pending"
	Active  = "active"
	Revoked = "revoked"
)

var (
	ErrInvitationInvalid  = errors.New("invitation invalid")
	ErrInvitationRequired = errors.New("invitation required")
	ErrBindingRequired    = errors.New("binding required")
	ErrJoinLimit          = errors.New("join limit reached")
	ErrKeyInUse           = errors.New("key in use")
)

// FormerDays is how long a station that left is remembered: a key or account that comes back within this time
// starts with the trust it had, not with a clean slate.
const FormerDays = 30

// MaxReturnsPerDay is how often a key may come back after leaving within a day. Coming back is not a new station
// (trust and age stay), so it does not count against JoinsPerDay; this keeps a key from churning instead.
const MaxReturnsPerDay = 5

// InvitationCheck decides, before an invitation is used up, whether this join may use it, and returns the account
// the station is to belong to (empty for none). An error leaves the invitation untouched.
type InvitationCheck func(invitationID int64, bound bool) (account string, err error)

// Station is one registered key.
type Station struct {
	ID            int64
	KeyFP         string
	PublicKey     string
	Alg           string // the algorithm of the key: keys.EdDSA or keys.MLDSA87
	JoinedFP      string // the key it joined with; the same as KeyFP unless it has moved to another since
	Status        string
	Trust         float64
	TrustOperator bool       // the trust was set by the operator; it never changes automatically
	TrustGainedAt *time.Time // last automatic gain
	TrustPenalty  *time.Time // last automatic penalty
	FarAt         *time.Time // the last combination that used the station found it far; nil: in line, or never used
	InvitationID  *int64
	JoinedAt      time.Time
	ApprovedAt    *time.Time
	LastSeenAt    *time.Time
	Profiles      int
	Account       string // opaque account id from an account service's binding, empty without
	Contributions int    // accepted contributions that changed something, since joining
	LastContrib   *time.Time
	Examples      int // examples behind the current contributions (real plus false alarms, all kinds)
	Reports       int
}

// Invitation is a code that lets stations join without waiting for approval.
type Invitation struct {
	ID        int64
	MaxUses   int
	Uses      int
	ExpiresAt *time.Time
	Revoked   bool
	Bound     bool // valid only with a binding from an account service
	CreatedAt time.Time
}

// CodeHash is how an invitation code is kept. The codes carry 128 random bits, so a plain hash is enough to make a
// copy of the database useless for joining.
func CodeHash(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// AddInvitation stores a new code (only its hash).
func (s *Store) AddInvitation(code string, maxUses int, expires *time.Time, bound bool, now time.Time) (int64, error) {
	var id int64
	err := s.db.QueryRow(s.q(`INSERT INTO invitations (code_hash, max_uses, uses, expires_at, revoked, bound,
		created_at) VALUES (?, ?, 0, ?, 0, ?, ?) RETURNING id`), CodeHash(code), maxUses, msPtr(expires),
		boolInt(bound), ms(now)).Scan(&id)
	return id, err
}

// Invitations lists all codes, newest first.
func (s *Store) Invitations() ([]Invitation, error) {
	rows, err := s.db.Query(`SELECT id, max_uses, uses, expires_at, revoked, bound, created_at FROM invitations
		ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Invitation
	for rows.Next() {
		var inv Invitation
		var exp sql.NullInt64
		var created int64
		if err := rows.Scan(&inv.ID, &inv.MaxUses, &inv.Uses, &exp, &inv.Revoked, &inv.Bound, &created); err != nil {
			return nil, err
		}
		inv.ExpiresAt, inv.CreatedAt = fromMS(exp), time.UnixMilli(created)
		out = append(out, inv)
	}
	return out, rows.Err()
}

// RevokeInvitation makes a code unusable.
func (s *Store) RevokeInvitation(id int64) (bool, error) {
	r, err := s.db.Exec(s.q("UPDATE invitations SET revoked = 1 WHERE id = ?"), id)
	return affected(r, err)
}

const stationCols = `s.id, s.key_fp, s.public_key, s.status, s.trust, s.trust_gained_at, s.invitation_id,
	s.joined_at, s.approved_at, s.last_seen_at, s.trust_operator, s.trust_penalized_at, s.far_at,
	(SELECT COUNT(*) FROM contributions c WHERE c.station_id = s.id), s.account, s.contributions_total,
	s.last_contribution_at,
	(SELECT COALESCE(SUM(k.n_real + k.n_false), 0) FROM contribution_kinds k
	   JOIN contributions c ON c.id = k.contribution_id WHERE c.station_id = s.id),
	(SELECT COUNT(*) FROM check_reports r WHERE r.station_id = s.id), s.alg, COALESCE(s.joined_fp, s.key_fp)`

type scanner interface{ Scan(...any) error }

func scanStation(r scanner) (*Station, error) {
	var st Station
	var gained, approved, seen, inv, penalized, farAt sql.NullInt64
	var joined int64
	var account sql.NullString
	var lastContrib sql.NullInt64
	if err := r.Scan(&st.ID, &st.KeyFP, &st.PublicKey, &st.Status, &st.Trust, &gained, &inv, &joined, &approved,
		&seen, &st.TrustOperator, &penalized, &farAt, &st.Profiles, &account, &st.Contributions, &lastContrib,
		&st.Examples, &st.Reports, &st.Alg, &st.JoinedFP); err != nil {
		return nil, err
	}
	st.Account, st.LastContrib, st.TrustPenalty = account.String, fromMS(lastContrib), fromMS(penalized)
	st.FarAt = fromMS(farAt)
	st.TrustGainedAt, st.ApprovedAt, st.LastSeenAt = fromMS(gained), fromMS(approved), fromMS(seen)
	st.JoinedAt = time.UnixMilli(joined)
	if inv.Valid {
		st.InvitationID = &inv.Int64
	}
	return &st, nil
}

// Station returns the station with this key fingerprint, or nil.
func (s *Store) Station(fp string) (*Station, error) {
	return s.station(s.db, fp)
}

// StationByAnyKey also finds a station by the key it joined with, for the operator: that is the fingerprint an
// account service shows until it has heard of the new one.
func (s *Store) StationByAnyKey(fp string) (*Station, error) {
	st, err := s.station(s.db, fp)
	if err != nil || st != nil {
		return st, err
	}
	st, err = scanStation(s.db.QueryRow(s.q("SELECT "+stationCols+" FROM stations s WHERE s.joined_fp = ?"), fp))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return st, err
}

type querier interface {
	QueryRow(string, ...any) *sql.Row
}

func (s *Store) station(q querier, fp string) (*Station, error) {
	st, err := scanStation(q.QueryRow(s.q("SELECT "+stationCols+" FROM stations s WHERE s.key_fp = ?"), fp))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return st, err
}

// Stations lists all stations in the order they joined.
func (s *Store) Stations() ([]Station, error) {
	rows, err := s.db.Query("SELECT " + stationCols + " FROM stations s ORDER BY s.id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Station
	for rows.Next() {
		st, err := scanStation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *st)
	}
	return out, rows.Err()
}

// Join registers a station. With a valid invitation code it is active at once; without one it waits for the
// operator, if allowPending. Joining again with the same key returns the existing station unchanged, so a station
// can retry after a lost answer without using up an invitation.
//
// With a code, check (if not nil) runs before the code is used up; a code created as bound needs a check that
// accepts it. maxPerDay (0: no limit) caps the stations that may join in 24 hours, counted inside the transaction
// so that parallel joins cannot slip past it together. A key or account that left within FormerDays keeps the
// trust it had, and the key its age, so that leaving and coming back resets nothing.
func (s *Store) Join(fp, alg, publicKey string, code *string, allowPending bool, trust float64, check InvitationCheck,
	maxPerDay int, now time.Time) (*Station, error) {
	var out *Station
	err := s.tx(func(tx *sql.Tx) error {
		existing, err := s.station(tx, fp)
		if err != nil || existing != nil {
			out = existing
			return err
		}
		// A key that a station has left behind for a new one is finished, also if that station was revoked since
		var left int
		if err := tx.QueryRow(s.q("SELECT COUNT(*) FROM stations WHERE joined_fp = ?"), fp).Scan(&left); err != nil {
			return err
		}
		if left > 0 {
			return ErrKeyInUse
		}
		if maxPerDay > 0 {
			n, err := s.joinsSince(tx, now.Add(-24*time.Hour))
			if err != nil {
				return err
			}
			if n >= maxPerDay {
				return ErrJoinLimit
			}
		}
		status := Pending
		var invID, accountVal any
		if code != nil {
			var id int64
			var bound bool
			err := tx.QueryRow(s.q(`SELECT id, bound FROM invitations
				WHERE code_hash = ? AND revoked = 0 AND uses < max_uses AND (expires_at IS NULL OR expires_at > ?)`),
				CodeHash(*code), ms(now)).Scan(&id, &bound)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrInvitationInvalid
			}
			if err != nil {
				return err
			}
			account := ""
			if check != nil {
				if account, err = check(id, bound); err != nil {
					return err
				}
			} else if bound {
				return ErrBindingRequired
			}
			// The conditions in the UPDATE repeat the check: two stations racing for the last use cannot both win
			n, err := tx.Exec(s.q(`UPDATE invitations SET uses = uses + 1 WHERE id = ? AND uses < max_uses`), id)
			if err != nil {
				return err
			}
			if used, _ := n.RowsAffected(); used == 0 {
				return ErrInvitationInvalid
			}
			status, invID = Active, id
			if account != "" {
				accountVal = account
			}
		} else if !allowPending {
			return ErrInvitationRequired
		}
		var approved any
		if status == Active {
			approved = ms(now)
		}
		joined := ms(now)
		// What a key or account left with, it comes back with
		var formerTrust float64
		var formerJoined, returns int64
		var returnsSince sql.NullInt64
		err = tx.QueryRow(s.q("SELECT trust, joined_at, returns, returns_since FROM former_stations WHERE key_fp = ?"),
			fp).Scan(&formerTrust, &formerJoined, &returns, &returnsSince)
		if err == nil {
			trust, joined = math.Min(trust, formerTrust), formerJoined
			if !returnsSince.Valid || now.Sub(time.UnixMilli(returnsSince.Int64)) >= 24*time.Hour {
				returns, returnsSince = 0, sql.NullInt64{Int64: ms(now), Valid: true}
			}
			returns++
			if returns > MaxReturnsPerDay {
				return ErrJoinLimit
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if account, ok := accountVal.(string); ok {
			var lowest sql.NullFloat64
			if err := tx.QueryRow(s.q("SELECT MIN(trust) FROM former_stations WHERE account = ?"), account).Scan(
				&lowest); err != nil {
				return err
			}
			if lowest.Valid {
				trust = math.Min(trust, lowest.Float64)
			}
		}
		if _, err := tx.Exec(s.q(`INSERT INTO stations (key_fp, alg, public_key, status, trust, invitation_id,
			joined_at, approved_at, account, returns, returns_since) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`), fp,
			alg, publicKey, status, trust, invID, joined, approved, accountVal, returns, returnsSince); err != nil {
			return err
		}
		if _, err := tx.Exec(s.q("DELETE FROM former_stations WHERE key_fp = ?"), fp); err != nil {
			return err
		}
		out, err = s.station(tx, fp)
		return err
	})
	return out, err
}

// MoveKey gives a station a new key in place of the one it has. The station stays the same one: its trust, account,
// age, contributions and reports hang on its id, not on the key. The key it joined with is remembered, because an
// account service knows the station by it. A key that belongs, or lately belonged, to a station is refused.
func (s *Store) MoveKey(st *Station, fp, alg, publicKey string, now time.Time) error {
	return s.tx(func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow(s.q(`SELECT (SELECT COUNT(*) FROM stations WHERE key_fp = ? OR joined_fp = ?) +
			(SELECT COUNT(*) FROM former_stations WHERE key_fp = ?)`), fp, fp, fp).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrKeyInUse
		}
		r, err := tx.Exec(s.q(`UPDATE stations SET key_fp = ?, alg = ?, public_key = ?,
			joined_fp = COALESCE(joined_fp, key_fp), moved_at = ? WHERE id = ? AND key_fp = ?`), fp, alg, publicKey,
			ms(now), st.ID, st.KeyFP)
		if err != nil {
			return err
		}
		if n, err := r.RowsAffected(); err != nil || n == 0 {
			return errors.Join(err, ErrKeyInUse) // moved by another request in the meantime
		}
		return nil
	})
}

// joinsSince counts the stations that joined since t, including those that have left since.
func (s *Store) joinsSince(q querier, t time.Time) (int, error) {
	var n, former int
	if err := q.QueryRow(s.q("SELECT COUNT(*) FROM stations WHERE joined_at >= ?"), ms(t)).Scan(&n); err != nil {
		return 0, err
	}
	if err := q.QueryRow(s.q("SELECT COUNT(*) FROM former_stations WHERE joined_at >= ?"), ms(t)).Scan(
		&former); err != nil {
		return 0, err
	}
	return n + former, nil
}

// RevokeAccount revokes every station of an account and deletes what they sent, and returns them.
func (s *Store) RevokeAccount(account string, now time.Time) ([]Station, error) {
	all, err := s.Stations()
	if err != nil {
		return nil, err
	}
	var revoked []Station
	for _, st := range all {
		if st.Account != account || account == "" || st.Status == Revoked {
			continue
		}
		if _, err := s.SetStatus(st.KeyFP, Revoked, now); err != nil {
			return nil, err
		}
		revoked = append(revoked, st)
	}
	return revoked, nil
}

// JoinsSince counts the stations that joined since t, including those that have left since.
func (s *Store) JoinsSince(t time.Time) (int, error) { return s.joinsSince(s.db, t) }

// SetStatus approves or revokes a station. Revoking also deletes its contributions and reports, as leaving does;
// the row stays so that the key cannot join again.
func (s *Store) SetStatus(fp, status string, now time.Time) (bool, error) {
	found := false
	err := s.tx(func(tx *sql.Tx) error {
		st, err := s.station(tx, fp)
		if err != nil || st == nil {
			return err
		}
		found = true
		if status == Active {
			_, err = tx.Exec(s.q("UPDATE stations SET status = ?, approved_at = ? WHERE id = ?"), status, ms(now),
				st.ID)
		} else {
			_, err = tx.Exec(s.q("UPDATE stations SET status = ? WHERE id = ?"), status, st.ID)
		}
		if err != nil || status != Revoked {
			return err
		}
		if _, err := tx.Exec(s.q("DELETE FROM contributions WHERE station_id = ?"), st.ID); err != nil {
			return err
		}
		_, err = tx.Exec(s.q("DELETE FROM check_reports WHERE station_id = ?"), st.ID)
		return err
	})
	return found, err
}

// Leave deletes a station with everything it sent (the cascades take contributions and reports). Key, account,
// trust and age stay in former_stations for FormerDays, for a station that comes back.
func (s *Store) Leave(st *Station, now time.Time) error {
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(s.q("DELETE FROM nonces WHERE key_fp = ?"), st.KeyFP); err != nil {
			return err
		}
		var account any
		if st.Account != "" {
			account = st.Account
		}
		var returns int64
		var returnsSince sql.NullInt64
		if err := tx.QueryRow(s.q("SELECT returns, returns_since FROM stations WHERE id = ?"), st.ID).Scan(&returns,
			&returnsSince); err != nil {
			return err
		}
		if _, err := tx.Exec(s.q(`INSERT INTO former_stations (key_fp, account, trust, joined_at, left_at, returns,
			returns_since) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (key_fp) DO UPDATE SET account = excluded.account,
			trust = excluded.trust, joined_at = excluded.joined_at, left_at = excluded.left_at,
			returns = excluded.returns, returns_since = excluded.returns_since`), st.KeyFP, account, st.Trust,
			ms(st.JoinedAt), ms(now), returns, returnsSince); err != nil {
			return err
		}
		_, err := tx.Exec(s.q("DELETE FROM stations WHERE id = ?"), st.ID)
		return err
	})
}

// Touch records that a station was seen.
func (s *Store) Touch(id int64, now time.Time) error {
	_, err := s.db.Exec(s.q("UPDATE stations SET last_seen_at = ? WHERE id = ?"), ms(now), id)
	return err
}

// SetTrust stores an automatic gain; gainedAt limits growth to once per day.
func (s *Store) SetTrust(id int64, trust float64, gainedAt time.Time) error {
	_, err := s.db.Exec(s.q("UPDATE stations SET trust = ?, trust_gained_at = ? WHERE id = ?"), trust,
		ms(gainedAt), id)
	return err
}

// PenalizeTrust stores an automatic penalty; penalizedAt limits penalties to once per day.
func (s *Store) PenalizeTrust(id int64, trust float64, penalizedAt time.Time) error {
	_, err := s.db.Exec(s.q("UPDATE stations SET trust = ?, trust_penalized_at = ? WHERE id = ?"), trust,
		ms(penalizedAt), id)
	return err
}

// SetFar records whether the last combination that used the station found it far from the reference (at nil:
// in line). For an anchor this is the doubt about its word: a doubted anchor decides nothing about models.
func (s *Store) SetFar(id int64, at *time.Time) error {
	var v any
	if at != nil {
		v = ms(*at)
	}
	_, err := s.db.Exec(s.q("UPDATE stations SET far_at = ? WHERE id = ?"), v, id)
	return err
}

// SetOperatorTrust stores the operator's decision, and lifts the doubt about the station (far_at): the operator
// has looked at it. With operator true the trust is the operator's and never
// changes automatically; false hands the station back to the automatic trust at the given value.
func (s *Store) SetOperatorTrust(id int64, trust float64, operator bool) error {
	_, err := s.db.Exec(s.q("UPDATE stations SET trust = ?, trust_operator = ?, far_at = NULL WHERE id = ?"), trust,
		boolInt(operator), id)
	return err
}

// UseNonce remembers a nonce; false means it was used before (a replayed request).
func (s *Store) UseNonce(fp, nonce string, expires time.Time) (bool, error) {
	r, err := s.db.Exec(s.q(`INSERT INTO nonces (key_fp, nonce, expires_at) VALUES (?, ?, ?)
		ON CONFLICT DO NOTHING`), fp, nonce, ms(expires))
	return affected(r, err)
}

func affected(r sql.Result, err error) (bool, error) {
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n > 0, err
}
