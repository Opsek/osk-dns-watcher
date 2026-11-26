package schedule

import (
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/Opsek/osk-dns-watcher/internal/decide"
	"github.com/Opsek/osk-dns-watcher/internal/observe/obs"
)

// zwLog ends runs as the caller does, Done then Judged, and keeps every
// report of moves with the instant at which Judged gave it.
type zwLog struct {
	t    testing.TB
	s    *Schedule
	told []string
	when []time.Time
}

func (l *zwLog) end(o obs.Observation, now time.Time, open []decide.Finding, changes ...decide.Change) {
	l.t.Helper()
	l.s.Done(o, now)
	if moves, ok := l.s.Judged(o, open, changes, now); ok && len(moves) > 0 {
		texts := schMoveTexts(moves)
		slices.Sort(texts)
		l.told = append(l.told, fmt.Sprintf("%s: %q", schWhen(now), texts))
		l.when = append(l.when, now)
	}
}

// serial ends a serial run that started at start, judged a second later.
func (l *zwLog) serial(start time.Time, s1, s2 uint32) {
	l.t.Helper()
	l.end(schSerialObs(l.t, start, s1, s2), start.Add(time.Second), nil)
}

// zone ends a usable run of k that started at start, judged a second later.
func (l *zwLog) zone(k obs.Key, start time.Time, open []decide.Finding, changes ...decide.Change) {
	l.t.Helper()
	l.end(schUsable(l.t, k, start), start.Add(time.Second), open, changes...)
}

// quiet ends serial runs with the serial given, one each serial interval,
// from start to until.
func (l *zwLog) quiet(start, until time.Time, serial uint32) {
	l.t.Helper()
	for at := start; !at.After(until); at = at.Add(schIv.Serial) {
		l.serial(at, serial, serial)
	}
}

// want compares the reports with the reports wanted, each the instant and
// the sorted move texts, and then wants Flush to give nothing.
func (l *zwLog) want(flushAt time.Time, want ...string) {
	l.t.Helper()
	if !slices.Equal(l.told, want) {
		l.t.Errorf("the moves were told\n\t%q\nwant\n\t%q", l.told, want)
	}
	if got := l.s.Flush(flushAt); len(got) != 0 {
		l.t.Errorf("Flush at %s gave %q, want nothing", schWhen(flushAt), schMoveTexts(got))
	}
}

func zwTold(at time.Time, moves ...string) string {
	slices.Sort(moves)
	return fmt.Sprintf("%s: %q", schWhen(at), moves)
}

// A watched record (shop) changes and its alert stays open; a TXT record that
// no line watches is added and removed; shop is put back. The two unwatched
// changes are told, the first at once when the second one moves the serial,
// the second as an update one other-interval after it; the put-back is told
// by its RESOLVED only.
func TestStandingAlertWithTwoUnwatchedChangesTellsBoth(t *testing.T) {
	zone := schZoneKeys(t)
	apex, ns, shop := zone[0], zone[1], zone[2]
	open := zcOpen(decide.RuleRecordSet, shop)
	l := &zwLog{t: t, s: rndNew(t)}
	// shop changes: its alert opens in the round.
	l.serial(schSec(7), 2, 2)
	l.zone(apex, schSec(8), nil)
	l.zone(ns, schSec(8), nil)
	l.zone(shop, schSec(8), nil, rndChange(decide.RuleRecordSet, decide.OpOpen, shop))
	l.serial(schSec(14), 2, 2)
	// a TXT record is added: the shop alert stands in the round.
	l.serial(schSec(21), 3, 3)
	for _, k := range []obs.Key{apex, ns} {
		l.zone(k, schSec(22), nil)
	}
	l.zone(shop, schSec(22), open)
	l.serial(schSec(28), 3, 3)
	// it is removed; ns2 lags one serial run.
	l.serial(schSec(35), 4, 3)
	for _, k := range []obs.Key{apex, ns} {
		l.zone(k, schSec(36), nil)
	}
	l.zone(shop, schSec(36), open)
	l.serial(schSec(42), 4, 4)
	for _, k := range []obs.Key{apex, ns} {
		l.zone(k, schSec(43), nil)
	}
	l.zone(shop, schSec(43), open)
	// shop is put back: its run in the round ends the alert.
	l.serial(schSec(49), 5, 5)
	l.zone(apex, schSec(50), nil)
	l.zone(ns, schSec(50), nil)
	l.zone(shop, schSec(50), open, rndChange(decide.RuleRecordSet, decide.OpResolve, shop))
	l.quiet(schSec(56), schSec(700), 5)
	l.want(schSec(701),
		zwTold(schSec(36), rndBoth(schSec(14), 2, schSec(21), 3)...),
		zwTold(schSec(337), rndMove(1, schSec(28), 3, schSec(35), 4), rndMove(2, schSec(35), 3, schSec(42), 4)))
}

// shop (other tier) changes and its alert stays open. A TXT record is added,
// seen late at ns2: the run that the late address starts may meet the same
// lag, so the LOW comes after the next own run of shop. It is removed: the
// update. shop is put back while a machine lags,
// and a backward move to the told serial starts the run that ends the alert:
// no further report.
func TestPutBackWithLagAfterTwoToldChanges(t *testing.T) {
	zone := schZoneKeys(t)
	apex, ns, shop := zone[0], zone[1], zone[2]
	open := zcOpen(decide.RuleRecordSet, shop)
	others := func(l *zwLog, start time.Time) {
		l.zone(apex, start, nil)
		l.zone(ns, start, nil)
	}
	l := &zwLog{t: t, s: rndNew(t)}
	l.serial(schSec(7), 2, 2)
	others(l, schSec(8))
	l.zone(shop, schSec(8), nil, rndChange(decide.RuleRecordSet, decide.OpOpen, shop))
	l.serial(schSec(14), 2, 2)
	// the TXT record added, ns2 late
	l.serial(schSec(21), 3, 2)
	others(l, schSec(22))
	l.zone(shop, schSec(22), open)
	l.serial(schSec(28), 3, 3)
	others(l, schSec(29))
	l.zone(shop, schSec(29), open)
	l.quiet(schSec(35), schSec(322), 3)
	l.zone(shop, schSec(29).Add(schIv.Other), open)
	l.quiet(schSec(336), schSec(343), 3)
	// the TXT record removed; its update comes at the next own run of shop,
	// more than one other-interval after the LOW
	l.serial(schSec(350), 4, 4)
	others(l, schSec(351))
	l.zone(shop, schSec(351), open)
	l.quiet(schSec(357), schSec(644), 4)
	l.zone(shop, schSec(351).Add(schIv.Other), open)
	l.serial(schSec(658), 4, 4)
	// shop put back: ns1 moves, its round still gets the changed record;
	// ns1 goes back to the told serial and that run ends the alert; ns1
	// moves again.
	l.serial(schSec(665), 5, 4)
	others(l, schSec(666))
	l.zone(shop, schSec(666), open)
	l.serial(schSec(672), 4, 4)
	others(l, schSec(673))
	// The backward move starts the run once the serial run is judged, at
	// T0+673s.
	l.zone(shop, schSec(673).Add(time.Millisecond), open, rndChange(decide.RuleRecordSet, decide.OpResolve, shop))
	l.serial(schSec(679), 5, 5)
	others(l, schSec(680))
	l.zone(shop, schSec(680), nil)
	l.quiet(schSec(686), schSec(1300), 5)
	l.want(schSec(1301),
		zwTold(schSec(330), rndMove(1, schSec(14), 2, schSec(21), 3), rndMove(2, schSec(21), 2, schSec(28), 3)),
		zwTold(schSec(652), rndBoth(schSec(343), 3, schSec(350), 4)...))
}

// With no notice at all, no move may be lost and none may wait for good.
// Runs answer, fail or take longer than a serial interval, some zone checks
// keep an alert open, and the serial moves often, with addresses that lag
// and go back. Once the moves stop, every serial that an address ends at is
// told by Judged alone within a bound, the serial is then seen quiet, and a
// stop has nothing left to tell.
func TestNoMoveIsLostWhenNoRunGivesANotice(t *testing.T) {
	type flight struct{ start, end time.Time }
	stopMoves := schSec(300)
	settled := stopMoves.Add(30 * time.Second)
	// A round needs one run of each zone check, a wait the next run of its
	// check, the report one other-interval: well inside this bound.
	bound := settled.Add(2*schIv.Other + 3*schIv.Fast)
	var cases, reported, waited int
	for c := range 80 {
		rng := schRand(c)
		s := New(schBase(t), nil, schIv)
		keys := map[string]obs.Key{}
		zone := map[string]bool{}
		for _, ch := range s.Checks() {
			keys[ch.Key.String()] = ch.Key
			zone[ch.Key.String()] = ch.Zone
		}
		standing := map[string]bool{}
		for k, z := range zone {
			standing[k] = z && rng.IntN(2) == 0
		}
		cur, prev := uint32(1), uint32(1)
		told := map[uint32]bool{}
		running := map[string]flight{}
		var quietAt time.Time
		for now := schT0; !now.After(bound); now = now.Add(250 * time.Millisecond) {
			if now.Before(stopMoves) && rng.IntN(30) == 0 {
				prev, cur = cur, cur+1
			}
			for _, k := range slices.Sorted(maps.Keys(running)) {
				f := running[k]
				if f.end.After(now) {
					continue
				}
				delete(running, k)
				key := keys[k]
				var o obs.Observation
				var open []decide.Finding
				switch {
				case key.Kind == obs.KindSerial:
					serve := func() uint32 {
						switch x := rng.IntN(10); {
						case now.Before(settled) && x == 0:
							return 0
						case now.Before(settled) && x < 4:
							return prev
						}
						return cur
					}
					o = schSerialObs(t, f.start, serve(), serve())
				case zone[k] && rng.IntN(5) == 0:
					o = schFailed(t, key, f.start)
				default:
					o = schUsable(t, key, f.start)
				}
				if standing[k] {
					open = zcOpen(decide.RuleRecordSet, key)
				}
				r := s.Done(o, now)
				if key.Kind == obs.KindSerial && r.Quiet && !now.Before(settled) && quietAt.IsZero() {
					quietAt = now
				}
				moves, ok := s.Judged(o, open, nil, now)
				if ok && len(moves) > 0 {
					reported++
					for _, m := range moves {
						told[m.To] = true
					}
				}
			}
			for _, ch := range s.Due(now) {
				d := time.Duration(100+rng.IntN(900)) * time.Millisecond
				if ch.Zone && rng.IntN(6) == 0 {
					d = time.Duration(8+rng.IntN(13)) * time.Second
				}
				running[ch.Key.String()] = flight{now, now.Add(d)}
			}
		}
		if cur > 1 {
			cases++
			if !told[cur] {
				t.Errorf("case %d: the last serial %d was never told (told %v)", c, cur, slices.Sorted(maps.Keys(told)))
			}
		}
		if quietAt.IsZero() {
			t.Errorf("case %d: no serial run after %s was quiet up to %s: moves still wait", c, schWhen(settled), schWhen(bound))
		}
		if got := s.Flush(bound); len(got) != 0 {
			t.Errorf("case %d: Flush gave %q after the bound", c, schMoveTexts(got))
		}
		if slices.ContainsFunc(slices.Collect(maps.Values(standing)), func(b bool) bool { return b }) {
			waited++
		}
	}
	t.Logf("%d cases with a change, %d reports, %d cases with an alert that stands", cases, reported, waited)
	if cases < 60 || reported < cases || waited < 40 {
		t.Fatalf("the cases do not show the rule: %d cases with a change, %d reports, %d with an alert that stands", cases, reported, waited)
	}
}
