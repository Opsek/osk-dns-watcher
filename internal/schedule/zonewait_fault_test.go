package schedule

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Opsek/osk-dns-watcher/internal/decide"
)

// A watched record changed and is put back; machines that lag still give the
// changed record to the round of the put-back and to the run that the late
// address starts. HIGH and RESOLVED tell the whole story: the end of the
// alert at the next own run of the check is the notice of the put-back, and
// no zone-changed report may come.
func TestPutBackStillSeenByTheRunOfALateAddressGivesNoZoneChangedReport(t *testing.T) {
	zone := schZoneKeys(t)
	apex, ns, www := zone[0], zone[1], zone[2]
	open := zcOpen(decide.RuleRecordSet, apex)
	l := &zwLog{t: t, s: rndNew(t)}
	l.serial(schSec(7), 2, 2)
	l.zone(apex, schSec(8), nil, rndChange(decide.RuleRecordSet, decide.OpOpen, apex))
	l.zone(ns, schSec(8), nil)
	l.zone(www, schSec(8), nil)
	l.serial(schSec(14), 2, 2)
	// the put-back, seen first at ns1
	l.serial(schSec(21), 3, 2)
	l.zone(apex, schSec(22), open)
	l.zone(ns, schSec(22), nil)
	l.zone(www, schSec(22), nil)
	// ns2 follows; the run that it starts still gets the changed record
	l.serial(schSec(28), 3, 3)
	l.zone(apex, schSec(29), open)
	l.zone(ns, schSec(29), nil)
	l.zone(www, schSec(29), nil)
	l.quiet(schSec(35), schSec(63), 3)
	l.zone(apex, schSec(22).Add(schIv.Fast), open, rndChange(decide.RuleRecordSet, decide.OpResolve, apex))
	l.quiet(schSec(70), schSec(400), 3)
	l.want(schSec(401))
}

// Moves wait beside the apex alert; the apex record is put back between the
// query of a serial run and the query of the apex run of the same tick. The
// apex run ends the alert, and the serial run, which started at the same
// instant, still shows the old serial: it saw the zone before the put-back,
// so it cannot show that no other change came. The waiting change is told.
func TestSerialRunOfTheTickOfTheNoticeDoesNotExplainTheWait(t *testing.T) {
	apex := schZoneKeys(t)[0]
	l := &zwLog{t: t, s: zcWaiting(t, decide.RuleRecordSet)}
	l.zone(apex, schSec(51), zcOpen(decide.RuleRecordSet, apex), rndChange(decide.RuleRecordSet, decide.OpResolve, apex))
	l.end(schSerialObs(t, schSec(51), 2, 2), schSec(52), nil)
	l.serial(schSec(58), 3, 3)
	for _, k := range schZoneKeys(t) {
		l.zone(k, schSec(59), nil)
	}
	l.quiet(schSec(65), schSec(700), 3)
	if !slices.ContainsFunc(l.told, func(s string) bool { return strings.Contains(s, schBothMoved[0]) }) {
		t.Errorf("the waiting change (serial 1 to 2) was never told; told %q", l.told)
	}
}

// A name is delegated to a server that does not answer, by two API calls:
// the runs of its check fail, and each shows the referral, so the zone alert
// opens in the round of the first move. That alert tells the change; no
// zone-changed report may come while the name stays delegated.
func TestDelegationToASilentServerIsToldByItsZoneAlertAlone(t *testing.T) {
	zone := schZoneKeys(t)
	apex, ns, www := zone[0], zone[1], zone[2]
	open := zcOpen(decide.RuleZone, apex)
	l := &zwLog{t: t, s: rndNew(t)}
	l.serial(schSec(7), 2, 2)
	l.end(schFailed(t, apex, schSec(8)), schSec(9), nil, rndChange(decide.RuleZone, decide.OpOpen, apex))
	l.zone(ns, schSec(8), nil)
	l.zone(www, schSec(8), nil)
	l.serial(schSec(14), 3, 3)
	l.end(schFailed(t, apex, schSec(15)), schSec(16), open)
	l.zone(ns, schSec(15), nil)
	l.zone(www, schSec(15), nil)
	next := schSec(15).Add(schIv.Fast)
	for at := schSec(21); at.Before(schSec(700)); at = at.Add(schIv.Serial) {
		if !next.After(at) {
			l.end(schFailed(t, apex, next), next.Add(time.Second), open)
			next = next.Add(schIv.Fast)
		}
		l.serial(at, 3, 3)
	}
	l.want(schSec(701))
}

// The alert of the apex record stands; an unwatched record changes, and the
// apex record is put back while a slow zone check still holds the round of
// the first change. The serial showed two new serials, and the run of the
// apex check after the first one gave no notice: the first change is told.
func TestUnwatchedChangeBeforeAPutBackThatJoinsItsRoundIsTold(t *testing.T) {
	zone := schZoneKeys(t)
	apex, ns, www := zone[0], zone[1], zone[2]
	open := zcOpen(decide.RuleRecordSet, apex)
	l := &zwLog{t: t, s: rndNew(t)}
	l.serial(schSec(7), 2, 2)
	l.zone(apex, schSec(8), open)
	l.zone(ns, schSec(8), nil)
	l.serial(schSec(14), 3, 3)
	l.zone(apex, schSec(15), open, rndChange(decide.RuleRecordSet, decide.OpResolve, apex))
	l.zone(ns, schSec(15), nil)
	l.end(schUsable(t, www, schSec(8)), schSec(18), nil)
	l.zone(www, schSec(18), nil)
	l.quiet(schSec(21), schSec(400), 3)
	first := rndMove(1, schT0, 1, schSec(7), 2)
	if !slices.ContainsFunc(l.told, func(s string) bool { return strings.Contains(s, first) }) {
		t.Errorf("the unwatched change (serial 1 to 2) was never told; told %q", l.told)
	}
}

// The serial moves to a new serial at every serial run, and one zone check
// takes longer than a serial interval for each run. The round of the first
// move could end when that check's first run after it ends; a later move
// must not put that report off for as long as the moves go on.
func TestMovesAtEverySerialRunBesideASlowZoneCheckAreTold(t *testing.T) {
	zone := schZoneKeys(t)
	apex, ns, www := zone[0], zone[1], zone[2]
	l := &zwLog{t: t, s: rndNew(t)}
	type event struct {
		at time.Time
		do func()
	}
	var events []event
	for i := 1; i <= 30; i++ {
		start, serial := schSec(7*i), uint32(i+1)
		events = append(events,
			event{start.Add(time.Second), func() { l.serial(start, serial, serial) }},
			event{start.Add(2 * time.Second), func() { l.zone(apex, start.Add(time.Second), nil) }},
			event{start.Add(2 * time.Second), func() { l.zone(ns, start.Add(time.Second), nil) }})
	}
	for start := schSec(8); start.Before(schSec(300)); start = start.Add(10 * time.Second) {
		events = append(events, event{start.Add(10 * time.Second), func() {
			l.end(schUsable(t, www, start), start.Add(10*time.Second), nil)
		}})
	}
	slices.SortStableFunc(events, func(a, b event) int { return a.at.Compare(b.at) })
	for _, e := range events {
		e.do()
	}
	if len(l.when) == 0 || l.when[0].After(schSec(60)) {
		t.Errorf("the reports came at %q, want the first one within a minute of the first move, while the moves go on", l.told)
	}
}
