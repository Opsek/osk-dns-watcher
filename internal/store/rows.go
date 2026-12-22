package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/Opsek/osk-dns-watcher/internal/decide"
)

type RowState uint8

const (
	RowPending RowState = iota + 1
	RowSent
	RowGivenUp
)

func (r RowState) String() string {
	switch r {
	case RowPending:
		return "pending"
	case RowSent:
		return "sent"
	case RowGivenUp:
		return "given-up"
	}
	return "row" + strconv.Itoa(int(r))
}

// Row is one pending delivery. Alert, Domain, Kind and Severity are those of
// the row's event and its alert; they are zero for the row of a notice.
type Row struct {
	ID             int64
	Channel, Label string
	Body           []byte
	Attempts       int
	Created        time.Time
	NextAt         time.Time
	Alert          int64
	Domain         string
	Kind           string // "open", "update", "escalate", "reminder" or "resolve"
	Severity       decide.Severity
}

// Done is the outcome of one attempt at a row.
type Done struct {
	State    RowState
	Attempts int
	NextAt   time.Time // the next attempt, when State is RowPending
	Reason   string
	At       time.Time // the attempt
}

// maxWait is the longest wait for the next attempt of a row. A next attempt
// further ahead was set while the clock ran ahead, and would otherwise hold
// the row back until the clock reaches it again.
const maxWait = time.Hour

// Due gives the pending rows of channel whose next attempt is not after now,
// or more than maxWait after it, by id.
func (s *Store) Due(channel string, now time.Time) ([]Row, error) {
	rows, err := s.db.Query(`SELECT delivery.id, delivery.label, delivery.body, delivery.attempts, delivery.created,
		delivery.next_at, coalesce(event.alert, 0), coalesce(alert.domain, ''), coalesce(event.kind, ''),
		coalesce(event.severity, 0)
		FROM delivery LEFT JOIN event ON event.id = delivery.event LEFT JOIN alert ON alert.id = event.alert
		WHERE delivery.channel = ? AND delivery.state = 'pending' AND (delivery.next_at <= ? OR delivery.next_at > ?)
		ORDER BY delivery.id`,
		channel, nanos(now), nanos(now.Add(maxWait)))
	if err != nil {
		return nil, wrap(err)
	}
	var due []Row
	for rows.Next() {
		r := Row{Channel: channel}
		var created, next int64
		if err := rows.Scan(&r.ID, &r.Label, &r.Body, &r.Attempts, &created, &next,
			&r.Alert, &r.Domain, &r.Kind, &r.Severity); err != nil {
			return nil, wrap(errors.Join(err, rows.Close()))
		}
		r.Created, r.NextAt = fromNanos(created), fromNanos(next)
		due = append(due, r)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, wrap(err)
	}
	return due, nil
}

// Record writes the outcome of an attempt at the pending row id. A row given
// up also gets a given-up event on its alert, in the same transaction, so
// that the failure is reported once.
func (s *Store) Record(id int64, d Done) error {
	tx, err := s.db.Begin()
	if err != nil {
		return wrap(err)
	}
	if err := record(tx, id, d); err != nil {
		return wrap(errors.Join(err, tx.Rollback()))
	}
	return wrap(tx.Commit())
}

// RecordAll writes ds[i], the outcome of one message, at each pending row
// ids[i] that the message carried, all or nothing: a crash can then repeat
// only the whole message.
func (s *Store) RecordAll(ids []int64, ds []Done) error {
	if len(ids) != len(ds) {
		return fmt.Errorf("store: %d rows and %d outcomes", len(ids), len(ds))
	}
	return s.inTx(func(tx *sql.Tx) error {
		for i, id := range ids {
			if err := record(tx, id, ds[i]); err != nil {
				return err
			}
		}
		return nil
	})
}

// Hold sets the next attempt of the rows ids to until. Only a pending row
// that was never tried moves: a row that failed keeps the wait of its
// failures.
func (s *Store) Hold(ids []int64, until time.Time) error {
	return s.inTx(func(tx *sql.Tx) error {
		for _, id := range ids {
			_, err := tx.Exec("UPDATE delivery SET next_at = ? WHERE id = ? AND state = 'pending' AND attempts = 0", nanos(until), id)
			if err != nil {
				return err
			}
		}
		return nil
	})
}

func record(tx *sql.Tx, id int64, d Done) error {
	next, done := nanos(d.At), nanos(d.At)
	if d.State == RowPending {
		next, done = nanos(d.NextAt), 0
	}
	res, err := tx.Exec(`UPDATE delivery SET state = ?, attempts = ?, next_at = ?, reason = ?, done_at = ?
		WHERE id = ? AND state = 'pending'`, d.State.String(), d.Attempts, next, d.Reason, done, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errors.Join(err, fmt.Errorf("delivery %d is not pending", id))
	}
	if d.State != RowGivenUp {
		return nil
	}
	_, err = tx.Exec(`INSERT INTO event (alert, kind, severity, was, value, at)
		SELECT event.alert, 'given-up', event.severity, event.was, delivery.channel || ': ' || ?, ?
		FROM delivery JOIN event ON event.id = delivery.event WHERE delivery.id = ?`, d.Reason, nanos(d.At), id)
	return err
}
