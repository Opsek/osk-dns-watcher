package schedule

import (
	"slices"
	"testing"
	"time"
)

// One unwatched change moves the serial from 1 to 2; then ns1 flaps between
// a stale machine (serial 1) and a fresh one (serial 2) at every serial run,
// while one zone check takes longer than a serial interval.
func TestFlappingAddressBesideASlowZoneCheck(t *testing.T) {
	zone := schZoneKeys(t)
	apex, ns, www := zone[0], zone[1], zone[2]
	l := &zwLog{t: t, s: rndNew(t)}
	type event struct {
		at time.Time
		do func()
	}
	var events []event
	for i := 1; i <= 40; i++ {
		start, s1 := schSec(7*i), uint32(2)
		if i%2 == 0 && i < 30 {
			s1 = 1
		}
		events = append(events,
			event{start.Add(time.Second), func() { l.serial(start, s1, 2) }},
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
	t.Logf("told %q", l.told)
	if len(l.when) == 0 || l.when[0].After(schSec(60)) {
		t.Errorf("first report not within a minute of the move")
	}
}
