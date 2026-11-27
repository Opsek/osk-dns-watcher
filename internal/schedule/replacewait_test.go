package schedule

import (
	"testing"
	"time"

	"github.com/Opsek/osk-dns-watcher/internal/decide"
)

// A Replace while the round's run of a check is in flight makes every check
// due at once. The run that it starts at once may meet the machine that lags
// as the round's run did: like a run that a later move starts at once, it can
// give the notice but cannot end the wait without one. The next own run, one
// interval after it, ends the wait.
func TestRunThatAReplaceStartsAtOnceDoesNotEndTheWait(t *testing.T) {
	zone := schZoneKeys(t)
	apex := zone[0]
	open := zcOpen(decide.RuleRecordSet, apex)
	s := schMoved(t) // the zone checks were handed out at T0+8s
	s.Replace(schBase(t))
	_, moves, ok := schEndOpen(t, s, schUsable(t, apex, schSec(8)), open, schSec(9))
	schWantJudged(t, "the round's run of the check, in flight at the Replace", moves, ok, false, nil)
	for _, k := range zone[1:] {
		_, moves, ok = schEnd(t, s, schUsable(t, k, schSec(8)), schSec(9))
		schWantJudged(t, "the round, "+k.String(), moves, ok, false, nil)
	}
	schStart(t, s, schSec(10), apex)
	_, moves, ok = schEndOpen(t, s, schUsable(t, apex, schSec(10)), open, schSec(11))
	schWantJudged(t, "the run that the Replace started at once, the difference still there", moves, ok, false, nil)
	next := schSec(10).Add(schIv.Fast)
	schStart(t, s, next, apex)
	_, moves, ok = schEndOpen(t, s, schUsable(t, apex, next), open, next.Add(time.Second))
	schWantJudged(t, "the next own run", moves, ok, true, schBothMoved)
}

// The same Replace, while a machine that lags still gives the changed record
// at the run that the Replace starts at once. The next own run sees the
// record put back and ends the alert: that end is the notice of the moves, so
// they are never told as a zone change.
func TestNoticeAtTheNextOwnRunAfterAReplaceExplainsTheMoves(t *testing.T) {
	zone := schZoneKeys(t)
	apex := zone[0]
	open := zcOpen(decide.RuleRecordSet, apex)
	s := schMoved(t)
	s.Replace(schBase(t))
	schEndOpen(t, s, schUsable(t, apex, schSec(8)), open, schSec(9))
	for _, k := range zone[1:] {
		schEnd(t, s, schUsable(t, k, schSec(8)), schSec(9))
	}
	schStart(t, s, schSec(10), apex)
	_, moves, ok := schEndOpen(t, s, schUsable(t, apex, schSec(10)), open, schSec(11))
	schWantJudged(t, "the run that the Replace started at once, the difference still there", moves, ok, false, nil)
	next := schSec(10).Add(schIv.Fast)
	schStart(t, s, next, apex)
	_, moves, ok = schEndOpen(t, s, schUsable(t, apex, next), open, next.Add(time.Second),
		rndChange(decide.RuleRecordSet, decide.OpResolve, apex))
	schWantJudged(t, "the next own run, which ends the alert", moves, ok, false, nil)
	zcSerialRun(t, s, next.Add(4*time.Second), 2, 2, 0, true, nil)
	if got := s.Flush(next.Add(5 * time.Second)); len(got) != 0 {
		t.Errorf("Flush gave %q, want nothing", schMoveTexts(got))
	}
}

// The same Replace, and the run that it starts at once ends the alert: that
// end is the notice of the moves, and a serial run after it explains them.
func TestRunThatAReplaceStartsAtOnceMayGiveTheNotice(t *testing.T) {
	zone := schZoneKeys(t)
	apex := zone[0]
	open := zcOpen(decide.RuleRecordSet, apex)
	s := schMoved(t)
	s.Replace(schBase(t))
	schEndOpen(t, s, schUsable(t, apex, schSec(8)), open, schSec(9))
	for _, k := range zone[1:] {
		schEnd(t, s, schUsable(t, k, schSec(8)), schSec(9))
	}
	schStart(t, s, schSec(10), apex)
	_, moves, ok := schEndOpen(t, s, schUsable(t, apex, schSec(10)), open, schSec(11),
		rndChange(decide.RuleRecordSet, decide.OpResolve, apex))
	schWantJudged(t, "the run that the Replace started at once, which ends the alert", moves, ok, false, nil)
	zcSerialRun(t, s, schSec(14), 2, 2, 0, true, nil)
	if got := s.Flush(schSec(15)); len(got) != 0 {
		t.Errorf("Flush gave %q, want nothing", schMoveTexts(got))
	}
}
