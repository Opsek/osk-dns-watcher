package schedule

import (
	"slices"
	"testing"
	"time"

	"github.com/Opsek/osk-dns-watcher/internal/decide"
	"github.com/Opsek/osk-dns-watcher/internal/observe/obs"
)

// The rows below state when a round reports its moves as a zone change that
// no watched record explains. Machines behind one address that lag a change
// serve the old records and the old serial for a while, and two rules keep
// the report true. When the run of a zone check in the round left an alert of
// its own standing, or gave no usable answer, the moves wait for the next run
// of that check: the alert may end there, and that end is the notice of the
// move. And a move to a serial that is known, because it was there at the
// first sight or the operator was told of it, is no change to tell.
//
// A wait must never lose or put off a change: a later move does not start it
// again, a run with no answer ends it, and only a notice of the waited check
// that surely covers every waiting move explains them.

// zcRound ends the three zone checks with usable runs that started at start,
// the first with the open findings given. Only the last run ends the round;
// it gives want, or nothing when want is empty.
func zcRound(t testing.TB, s *Schedule, what string, start time.Time, open []decide.Finding, want []string) {
	t.Helper()
	for i, k := range schZoneKeys(t) {
		var mine []decide.Finding
		if i == 0 {
			mine = open
		}
		_, moves, ok := schEndOpen(t, s, schUsable(t, k, start), mine, start.Add(time.Second))
		if i < 2 {
			schWantJudged(t, what+", "+k.String(), moves, ok, false, nil)
			continue
		}
		schWantJudged(t, what+", the last zone check", moves, ok, len(want) > 0, want)
	}
}

// zcNoticeRound ends the round with a notice of its own in the run of the
// first zone check; the runs started at start.
func zcNoticeRound(t testing.TB, s *Schedule, start time.Time) {
	t.Helper()
	for i, k := range schZoneKeys(t) {
		var changes []decide.Change
		if i == 0 {
			changes = []decide.Change{rndOwn(k)}
		}
		_, moves, ok := schEnd(t, s, schUsable(t, k, start), start.Add(time.Second), changes...)
		schWantJudged(t, "the round with a notice, "+k.String(), moves, ok, false, nil)
	}
}

// zcSerialRun ends a serial run that started at start with the serials of
// ns1 and ns2 (0: no answer), and wants n moves and Judged as given.
func zcSerialRun(t testing.TB, s *Schedule, start time.Time, s1, s2 uint32, n int, wantOK bool, want []string) {
	t.Helper()
	r, moves, ok := schEnd(t, s, schSerialObs(t, start, s1, s2), start.Add(time.Second))
	if len(r.Moves) != n {
		t.Fatalf("the serial run at %s moved %q, want %d moves", schWhen(start), schMoveTexts(r.Moves), n)
	}
	schWantJudged(t, "the serial run at "+schWhen(start), moves, ok, wantOK, want)
}

func zcOpen(rule decide.Rule, k obs.Key) []decide.Finding {
	return []decide.Finding{{Rule: rule, Check: k}}
}

// ---- A difference that stands ----

// zcWaiting gives the schedule of schMoved whose round ended at T0+9 with no
// notice, while the run of the apex A set had an alert of rule open: the
// round waits for the next run of that check.
func zcWaiting(t testing.TB, rule decide.Rule) *Schedule {
	t.Helper()
	s := schMoved(t)
	zcRound(t, s, "the round with a difference that stands", schSec(8), zcOpen(rule, schZoneKeys(t)[0]), nil)
	return s
}

// The case of a change put back while a machine that lags still gives the
// changed record: the alert of the check stands in its run of the round, and
// its next run sees the record put back and ends the alert. That end is the
// notice of the move: nothing is reported, then or later.
func TestStandingDifferenceThatEndsAtTheNextRunExplainsTheMoves(t *testing.T) {
	apex := schZoneKeys(t)[0]
	for _, rule := range rndRules {
		t.Run(rule.String(), func(t *testing.T) {
			s := zcWaiting(t, rule)
			_, moves, ok := schEndOpen(t, s, schUsable(t, apex, schSec(51)), zcOpen(rule, apex), schSec(52),
				rndChange(rule, decide.OpResolve, apex))
			schWantJudged(t, "the next run, which ends the alert", moves, ok, false, nil)
			_, moves, ok = schEnd(t, s, schSerialObs(t, schSec(56), 2, 2), schSec(57))
			schWantJudged(t, "a quiet serial run after it", moves, ok, true, nil)
			if got := s.Flush(schSec(58)); len(got) != 0 {
				t.Errorf("Flush gave %q, want nothing", schMoveTexts(got))
			}
		})
	}
}

// When the next run of the check shows the difference again with no notice,
// the moves are told then. Until that run, nothing ends the wait: a run of
// another check, a run of the check that started before the round ended, or
// a quiet serial run, which also ends no notice.
func TestStandingDifferenceThatStaysIsToldAfterTheNextRun(t *testing.T) {
	zone := schZoneKeys(t)
	apex, ns := zone[0], zone[1]
	open := zcOpen(decide.RuleRecordSet, apex)
	s := zcWaiting(t, decide.RuleRecordSet)
	_, moves, ok := schEnd(t, s, schUsable(t, ns, schSec(20)), schSec(21))
	schWantJudged(t, "a run of another check", moves, ok, false, nil)
	_, moves, ok = schEndOpen(t, s, schUsable(t, apex, schSec(8).Add(time.Second/2)), open, schSec(22))
	schWantJudged(t, "a run that started before the round ended", moves, ok, false, nil)
	_, moves, ok = schEnd(t, s, schSerialObs(t, schSec(35), 2, 2), schSec(36))
	schWantJudged(t, "a quiet serial run while the moves wait", moves, ok, false, nil)
	_, moves, ok = schEndOpen(t, s, schUsable(t, apex, schSec(51)), open, schSec(52))
	schWantJudged(t, "the next usable run, with the difference still there", moves, ok, true, schBothMoved)
}

// The next own run of the check ends the wait also when it gives no usable
// answer: it saw nothing, so it explains nothing, and the moves are told at
// once, not when the failures of the check reach their limit. That the check
// fails is no notice: its check-failing alert, opened or kept, explains
// nothing.
func TestNextRunWithNoAnswerTellsTheWaitingMoves(t *testing.T) {
	apex := schZoneKeys(t)[0]
	for _, op := range []decide.Op{decide.OpOpen, decide.OpUpdate} {
		t.Run(op.String(), func(t *testing.T) {
			s := zcWaiting(t, decide.RuleRecordSet)
			_, moves, ok := schEndOpen(t, s, schFailed(t, apex, schSec(51)), zcOpen(decide.RuleRecordSet, apex), schSec(52),
				rndChange(decide.RuleCheckFailing, op, apex))
			schWantJudged(t, "the next own run, with no usable answer", moves, ok, true, schBothMoved)
		})
	}
}

// The round ran the check at T0+8s and the check runs every 43 s: its next
// own run starts at T0+51s. A run that started when the round ended may give
// the notice; a run with no notice ends the wait only from T0+51s on.
func TestNextOwnRunOfTheCheckIsWhatEndsTheWait(t *testing.T) {
	apex := schZoneKeys(t)[0]
	open := zcOpen(decide.RuleRecordSet, apex)
	ended, next := schSec(9), schSec(51) // zcRound judges the runs one second after their start
	t.Run("a notice when the round ended", func(t *testing.T) {
		s := zcWaiting(t, decide.RuleRecordSet)
		_, moves, ok := schEndOpen(t, s, schUsable(t, apex, ended), open, schSec(10),
			rndChange(decide.RuleRecordSet, decide.OpResolve, apex))
		schWantJudged(t, "a run that started when the round ended, with a notice", moves, ok, false, nil)
		zcSerialRun(t, s, schSec(14), 2, 2, 0, true, nil)
	})
	t.Run("no notice", func(t *testing.T) {
		s := zcWaiting(t, decide.RuleRecordSet)
		early := next.Add(-time.Nanosecond)
		_, moves, ok := schEndOpen(t, s, schUsable(t, apex, early), open, early.Add(time.Second))
		schWantJudged(t, "a run one nanosecond before the next own run", moves, ok, false, nil)
		_, moves, ok = schEndOpen(t, s, schUsable(t, apex, next), open, next.Add(time.Second))
		schWantJudged(t, "the next own run", moves, ok, true, schBothMoved)
	})
}

// A run begins a little after the schedule hands it out, by a lag that
// differs from run to run. The round's run of the check began 500 ms late
// and its next own run only 100 ms late, so that run began less than one
// interval after the round's run: it still is the next own run, due one
// interval after the round's run was handed out, and it ends the wait.
func TestNextOwnRunEndsTheWaitWhateverTheLagOfItsStart(t *testing.T) {
	zone := schZoneKeys(t)
	apex := zone[0]
	open := zcOpen(decide.RuleRecordSet, apex)
	s := schMoved(t) // the zone checks were handed out at T0+8s
	late := schSec(8).Add(500 * time.Millisecond)
	_, moves, ok := schEndOpen(t, s, schUsable(t, apex, late), open, schSec(9))
	schWantJudged(t, "the round's run of the check, begun late", moves, ok, false, nil)
	for _, k := range zone[1:] {
		_, moves, ok = schEnd(t, s, schUsable(t, k, schSec(8)), schSec(9))
		schWantJudged(t, "the round, "+k.String(), moves, ok, false, nil)
	}
	due := schSec(8).Add(schIv.Fast)
	schStart(t, s, due, apex)
	begun := due.Add(100 * time.Millisecond)
	_, moves, ok = schEndOpen(t, s, schUsable(t, apex, begun), open, begun.Add(time.Second))
	schWantJudged(t, "the next own run of the check", moves, ok, true, schBothMoved)
}

// A notice of a check that the moves do not wait for tells of a change of
// that check, which a serial move of its own shows; it does not end the wait.
func TestNoticeOfAnotherCheckDoesNotEndTheWait(t *testing.T) {
	zone := schZoneKeys(t)
	apex, www := zone[0], zone[2]
	s := zcWaiting(t, decide.RuleRecordSet)
	_, moves, ok := schEnd(t, s, schUsable(t, www, schSec(20)), schSec(21), rndOwn(www))
	schWantJudged(t, "a run of another check with a notice", moves, ok, false, nil)
	_, moves, ok = schEndOpen(t, s, schUsable(t, apex, schSec(51)), zcOpen(decide.RuleRecordSet, apex), schSec(52))
	schWantJudged(t, "the next run of the check, with the difference still there", moves, ok, true, schBothMoved)
}

// Moves that wait live only in memory: a stop tells them.
func TestWaitingMovesAreToldAtAStop(t *testing.T) {
	s := zcWaiting(t, decide.RuleRecordSet)
	if got := schMoveTexts(s.Flush(schSec(20))); !schSameMoves(got, schBothMoved) {
		t.Errorf("Flush gave %q, want %q", got, schBothMoved)
	}
	if again := s.Flush(schSec(21)); len(again) != 0 {
		t.Errorf("a second Flush gave %q, want nothing", schMoveTexts(again))
	}
}

// A move to another new serial while moves wait is another change: a notice
// at the next run of the check may be about either, and none covers both.
// The waiting moves are told at once, and the new move has a round of its
// own.
func TestMoveToANewSerialTellsTheWaitingMovesAtOnce(t *testing.T) {
	s := zcWaiting(t, decide.RuleRecordSet)
	zcSerialRun(t, s, schSec(21), 3, 3, 2, true, schBothMoved)
	zcRound(t, s, "the round of the new move, with the difference still there", schSec(22),
		zcOpen(decide.RuleRecordSet, schZoneKeys(t)[0]), nil)
	if got, want := schMoveTexts(s.Flush(schSec(23))), rndBoth(schSec(7), 2, schSec(21), 3); !schSameMoves(got, want) {
		t.Errorf("Flush gave %q, want %q", got, want)
	}
}

// A zone whose serial moves more often than the waited check runs still
// gets its report: each move lets the moves before it go, and the reports
// keep their bound of one for each other-interval.
func TestFrequentMovesBesideAStandingAlertAreTold(t *testing.T) {
	apex := schZoneKeys(t)[0]
	open := zcOpen(decide.RuleRecordSet, apex)
	s := schMoved(t)
	zcRound(t, s, "the first round", schSec(8), open, nil)
	var told []time.Time
	var last []decide.Move
	start := schSec(14)
	for i := range uint32(30) {
		_, moves, ok := schEnd(t, s, schSerialObs(t, start, 3+i, 3+i), start.Add(time.Second))
		if ok && len(moves) > 0 {
			told, last = append(told, start.Add(time.Second)), moves
		}
		zcRound(t, s, "a round with the difference still there", start.Add(time.Second), open, nil)
		start = start.Add(14 * time.Second)
	}
	// The first run of the apex check after the first move is due at T0+51s.
	if len(told) == 0 || told[0].After(schSec(51)) {
		t.Fatalf("the moves were told at %v, want a first report by T0+51s", told)
	}
	if len(told) < 2 || told[1].Sub(told[0]) < schIv.Other || told[1].Sub(told[0]) > schIv.Other+14*time.Second {
		t.Errorf("reports at %v, want a second one about one other-interval after the first", told)
	}
	if last[0].From == 1 {
		t.Errorf("the last report holds the first move again: %q", schMoveTexts(last))
	}
}

// A move to a serial that the waiting moves go to, as a machine that lags
// gives, shows no other change: it joins them and does not start the wait
// again. The run that it starts at once may meet the same lag, so without a
// notice it ends nothing; the next own run of the check, still due one
// interval after the round's run, tells them all.
func TestMoveToTheWaitingSerialJoinsTheWaitWithoutStartingItAgain(t *testing.T) {
	apex := schZoneKeys(t)[0]
	open := zcOpen(decide.RuleRecordSet, apex)
	s := rndNew(t)
	zcSerialRun(t, s, schSec(7), 2, 1, 1, false, nil)
	zcRound(t, s, "the round of the first address", schSec(8), open, nil)
	zcSerialRun(t, s, schSec(14), 2, 2, 1, false, nil)
	_, moves, ok := schEndOpen(t, s, schUsable(t, apex, schSec(15)), open, schSec(16))
	schWantJudged(t, "the run of the check that the late address started", moves, ok, false, nil)
	_, moves, ok = schEndOpen(t, s, schUsable(t, apex, schSec(51)), open, schSec(52))
	schWantJudged(t, "the next own run of the check", moves, ok, true,
		[]string{rndMove(1, schT0, 1, schSec(7), 2), rndMove(2, schSec(7), 1, schSec(14), 2)})
}

// A watched record changed and its alert is open; an unwatched record
// changes, and the watched record is put back before the next run of
// its check. The end of the alert tells of the put-back only; the unwatched
// change is told, whether a serial run or the run of the check sees the
// put-back first.
func TestPutBackAfterAnUnwatchedChangeLeavesThatChangeToBeTold(t *testing.T) {
	apex := schZoneKeys(t)[0]
	open := zcOpen(decide.RuleRecordSet, apex)
	resolve := rndChange(decide.RuleRecordSet, decide.OpResolve, apex)
	// putBackRound ends the round of the put-back, in which the run of the
	// check ends the alert, or finds it ended.
	putBackRound := func(t *testing.T, s *Schedule, start time.Time, ends bool) {
		for i, k := range schZoneKeys(t) {
			var mine []decide.Finding
			var changes []decide.Change
			if i == 0 && ends {
				mine, changes = open, []decide.Change{resolve}
			}
			_, moves, ok := schEndOpen(t, s, schUsable(t, k, start), mine, start.Add(time.Second), changes...)
			schWantJudged(t, "the round of the put-back, "+k.String(), moves, ok, false, nil)
		}
	}
	t.Run("the serial run first", func(t *testing.T) {
		s := zcWaiting(t, decide.RuleRecordSet)
		zcSerialRun(t, s, schSec(21), 3, 3, 2, true, schBothMoved)
		putBackRound(t, s, schSec(22), true)
		if got := s.Flush(schSec(30)); len(got) != 0 {
			t.Errorf("Flush gave %q, want nothing", schMoveTexts(got))
		}
	})
	t.Run("the run of the check first", func(t *testing.T) {
		s := zcWaiting(t, decide.RuleRecordSet)
		zcSerialRun(t, s, schSec(35), 2, 2, 0, false, nil)
		_, moves, ok := schEndOpen(t, s, schUsable(t, apex, schSec(51)), open, schSec(52), resolve)
		schWantJudged(t, "the next run of the check, which ends the alert", moves, ok, false, nil)
		zcSerialRun(t, s, schSec(56), 3, 3, 2, true, schBothMoved)
		putBackRound(t, s, schSec(57), false)
		if got := s.Flush(schSec(60)); len(got) != 0 {
			t.Errorf("Flush gave %q, want nothing", schMoveTexts(got))
		}
	})
}

// A watched record that changes and is put back gives its alert and its end,
// and no zone-changed report: each round has its notice. Also when a machine
// that lags still gives the changed record to the round of the put-back, a
// late address joins the wait, and the next run of the check ends the alert.
func TestSingleWatchedChangeAndItsPutBackGiveNoZoneChangedReport(t *testing.T) {
	apex := schZoneKeys(t)[0]
	open := zcOpen(decide.RuleRecordSet, apex)
	opened := rndChange(decide.RuleRecordSet, decide.OpOpen, apex)
	resolve := rndChange(decide.RuleRecordSet, decide.OpResolve, apex)
	change := func(t *testing.T, s *Schedule) {
		zcSerialRun(t, s, schSec(7), 2, 2, 2, false, nil)
		_, moves, ok := schEnd(t, s, schUsable(t, apex, schSec(8)), schSec(9), opened)
		schWantJudged(t, "the run that opens the alert", moves, ok, false, nil)
		zcRound(t, s, "the rest of the round of the change", schSec(8), nil, nil)
		zcSerialRun(t, s, schSec(14), 2, 2, 0, true, nil)
	}
	t.Run("the put-back seen at once", func(t *testing.T) {
		s := rndNew(t)
		change(t, s)
		zcSerialRun(t, s, schSec(21), 3, 3, 2, false, nil)
		_, moves, ok := schEndOpen(t, s, schUsable(t, apex, schSec(22)), open, schSec(23), resolve)
		schWantJudged(t, "the run that ends the alert", moves, ok, false, nil)
		zcRound(t, s, "the rest of the round of the put-back", schSec(22), nil, nil)
		zcSerialRun(t, s, schSec(28), 3, 3, 0, true, nil)
		if got := s.Flush(schSec(30)); len(got) != 0 {
			t.Errorf("Flush gave %q, want nothing", schMoveTexts(got))
		}
	})
	t.Run("a machine that lags", func(t *testing.T) {
		s := rndNew(t)
		change(t, s)
		zcSerialRun(t, s, schSec(21), 3, 2, 1, false, nil)
		zcRound(t, s, "the round of the put-back, with the old record", schSec(22), open, nil)
		zcSerialRun(t, s, schSec(28), 3, 3, 1, false, nil)
		for i, k := range schZoneKeys(t) {
			var mine []decide.Finding
			var changes []decide.Change
			if i == 0 {
				mine, changes = open, []decide.Change{resolve}
			}
			_, moves, ok := schEndOpen(t, s, schUsable(t, k, schSec(29)), mine, schSec(30), changes...)
			schWantJudged(t, "the runs after the late address, "+k.String(), moves, ok, false, nil)
		}
		zcSerialRun(t, s, schSec(35), 3, 3, 0, true, nil)
		if got := s.Flush(schSec(37)); len(got) != 0 {
			t.Errorf("Flush gave %q, want nothing", schMoveTexts(got))
		}
	})
}

// A check that leaves the zone with Replace can hold no wait: the moves are
// told at the next judgement.
func TestReplaceEndsTheWaitForACheckThatLeftTheZone(t *testing.T) {
	zone := schZoneKeys(t)
	s := schMoved(t)
	for _, k := range zone[:2] {
		_, moves, ok := schEnd(t, s, schUsable(t, k, schSec(8)), schSec(9))
		schWantJudged(t, k.String(), moves, ok, false, nil)
	}
	_, moves, ok := schEndOpen(t, s, schUsable(t, zone[2], schSec(8)), zcOpen(decide.RuleRecordSet, zone[2]), schSec(9))
	schWantJudged(t, "www with a difference that stands", moves, ok, false, nil)
	s.Replace(schFile(t, "corp.test. NS ns1.corp.test. | ns2.corp.test.", "corp.test. A 10.53.0.80",
		"www.corp.test. A 10.53.0.81", "www.corp.test. NS ns1.www.corp.test."))
	_, moves, ok = schEnd(t, s, schUsable(t, zone[0], schSec(20)), schSec(21))
	schWantJudged(t, "the next judgement", moves, ok, true, schBothMoved)
}

// The same Replace before the round ends: the check that stood and left the
// zone starts no wait, and the round reports at its last zone check.
func TestReplaceBeforeTheRoundEndsDropsACheckThatStood(t *testing.T) {
	zone := schZoneKeys(t)
	s := schMoved(t)
	_, moves, ok := schEndOpen(t, s, schUsable(t, zone[2], schSec(8)), zcOpen(decide.RuleRecordSet, zone[2]), schSec(9))
	schWantJudged(t, "www with a difference that stands", moves, ok, false, nil)
	s.Replace(schFile(t, "corp.test. NS ns1.corp.test. | ns2.corp.test.", "corp.test. A 10.53.0.80",
		"www.corp.test. A 10.53.0.81", "www.corp.test. NS ns1.www.corp.test."))
	_, moves, ok = schEnd(t, s, schUsable(t, zone[0], schSec(8)), schSec(10))
	schWantJudged(t, zone[0].String(), moves, ok, false, nil)
	_, moves, ok = schEnd(t, s, schUsable(t, zone[1], schSec(8)), schSec(10))
	schWantJudged(t, "the last zone check", moves, ok, true, schBothMoved)
}

// An open alert alone explains nothing: a run outside the round with an
// alert that stands, and no notice, leaves the next move to be told.
func TestOpenAlertAloneExplainsNothing(t *testing.T) {
	zone := schZoneKeys(t)
	s := rndNew(t)
	_, moves, ok := schEndOpen(t, s, schUsable(t, zone[0], schSec(5)), zcOpen(decide.RuleRecordSet, zone[0]), schSec(6))
	schWantJudged(t, "a run with an alert that stands", moves, ok, false, nil)
	rndMoveRun(t, s, schSec(14), 2, 2, 2)
	zcRound(t, s, "the round", schSec(15), nil, rndBoth(schT0, 1, schSec(14), 2))
}

// An open alert that says nothing of a record of the zone, such as one of a
// check that fails or is not covered, holds nothing back.
func TestOpenAlertOfAnotherRuleHoldsNothing(t *testing.T) {
	zone := schZoneKeys(t)
	for _, rule := range rndOtherRules() {
		t.Run(rule.String(), func(t *testing.T) {
			s := schMoved(t)
			zcRound(t, s, "the round", schSec(8), zcOpen(rule, zone[0]), schBothMoved)
		})
	}
}

// Only the alerts of the check that ran count, as in decide.
func TestOpenDifferenceOfAnotherCheckHoldsNothing(t *testing.T) {
	zone := schZoneKeys(t)
	s := schMoved(t)
	zcRound(t, s, "the round", schSec(8), zcOpen(decide.RuleRecordSet, zone[1]), schBothMoved)
}

// A run with no usable answer that tells no change of the zone, only that the
// check fails, counts for the round and explains nothing; the moves wait for
// the next own run of its check, with an alert open or none. That run tells
// them, also when it fails again, and not when the failures reach their
// limit; when it answers and shows the change, its notice explains them.
func TestFailedRunInTheRoundHoldsTheMovesForOneRun(t *testing.T) {
	zone := schZoneKeys(t)
	apex := zone[0]
	round := func(t *testing.T, open []decide.Finding) *Schedule {
		s := schMoved(t)
		_, moves, ok := schEndOpen(t, s, schFailed(t, apex, schSec(8)), open, schSec(9),
			rndChange(decide.RuleCheckFailing, decide.OpOpen, apex))
		schWantJudged(t, "the failed run with its check-failing alert", moves, ok, false, nil)
		for _, k := range zone[1:] {
			_, moves, ok := schEnd(t, s, schUsable(t, k, schSec(8)), schSec(9))
			schWantJudged(t, "the round, "+k.String(), moves, ok, false, nil)
		}
		return s
	}
	for _, c := range []struct {
		name string
		open []decide.Finding
	}{{"no alert open", nil}, {"an alert open", zcOpen(decide.RuleZone, apex)}} {
		t.Run(c.name, func(t *testing.T) {
			s := round(t, c.open)
			_, moves, ok := schEndOpen(t, s, schFailed(t, apex, schSec(51)), c.open, schSec(52))
			schWantJudged(t, "the next run, with no usable answer again", moves, ok, true, schBothMoved)
		})
	}
	t.Run("the next run shows the change", func(t *testing.T) {
		s := round(t, nil)
		rndNotice(t, s, apex, schSec(51), schSec(52), rndOwn(apex))
		zcSerialRun(t, s, schSec(56), 2, 2, 0, true, nil)
	})
}

// ---- A serial that is known ----

// An address that lags gives, after a quiet serial run, the serial whose
// change a notice told: the move starts the zone checks again, and the round
// reports nothing. A move to a new serial after it is told at once.
func TestLateMoveToAToldSerialIsNoNews(t *testing.T) {
	zone := schZoneKeys(t)
	s := rndNew(t)
	zcSerialRun(t, s, schSec(7), 2, 1, 1, false, nil)
	zcNoticeRound(t, s, schSec(8))
	zcSerialRun(t, s, schSec(14), 2, 1, 0, true, nil)
	zcSerialRun(t, s, schSec(21), 2, 2, 1, false, nil)
	schStart(t, s, schSec(22), zone...)
	zcRound(t, s, "the round of the late address", schSec(22), nil, nil)
	zcSerialRun(t, s, schSec(28), 3, 3, 2, false, nil)
	zcRound(t, s, "the round of a new serial", schSec(29), nil, rndBoth(schSec(21), 2, schSec(28), 3))
}

// A move back to the serial from before a change that a notice told, as a
// machine that lags gives, is no news: also when the alerts of that change
// still stand, the round waits for the next run, and the difference stays.
func TestBackwardMoveToAToldSerialIsNoNews(t *testing.T) {
	apex := schZoneKeys(t)[0]
	for _, standing := range []bool{false, true} {
		t.Run(map[bool]string{false: "no alert open", true: "beside an alert that stands"}[standing], func(t *testing.T) {
			s := rndNew(t)
			zcSerialRun(t, s, schSec(7), 2, 2, 2, false, nil)
			zcNoticeRound(t, s, schSec(8))
			zcSerialRun(t, s, schSec(14), 2, 2, 0, true, nil)
			zcSerialRun(t, s, schSec(21), 2, 1, 1, false, nil)
			if !standing {
				zcRound(t, s, "the round of the move back", schSec(22), nil, nil)
				return
			}
			open := zcOpen(decide.RuleRecordSet, apex)
			zcRound(t, s, "the round of the move back", schSec(22), open, nil)
			_, moves, ok := schEndOpen(t, s, schUsable(t, apex, schSec(65)), open, schSec(66))
			schWantJudged(t, "the next run, with the difference still there", moves, ok, false, nil)
			if got := s.Flush(schSec(67)); len(got) != 0 {
				t.Errorf("Flush gave %q, want nothing", schMoveTexts(got))
			}
		})
	}
}

// A move to another new serial ends a round that a notice explains; that
// notice told the serial of the round. When a machine that lags later gives
// that serial again, the move back is no news.
func TestMoveBackToASerialExplainedWhenAMoveEndedItsRoundIsNoNews(t *testing.T) {
	zone := schZoneKeys(t)
	s := rndNew(t)
	zcSerialRun(t, s, schSec(7), 2, 2, 2, false, nil)
	rndNotice(t, s, zone[0], schSec(8), schSec(9), rndOwn(zone[0]))
	zcSerialRun(t, s, schSec(14), 3, 3, 2, false, nil)
	zcNoticeRound(t, s, schSec(15))
	zcSerialRun(t, s, schSec(21), 3, 3, 0, true, nil)
	zcSerialRun(t, s, schSec(28), 2, 3, 1, false, nil)
	zcRound(t, s, "the round of the move back", schSec(29), nil, nil)
}

// The notice at the next run of a check that stood explains the waiting
// moves once a serial run shows no other change; that notice told their
// serial. A machine that lags and goes to the old serial and back to the
// told one shows no news in either round.
func TestMoveBackToASerialThatExplainedWaitingMovesIsNoNews(t *testing.T) {
	apex := schZoneKeys(t)[0]
	open := zcOpen(decide.RuleRecordSet, apex)
	s := zcWaiting(t, decide.RuleRecordSet)
	_, moves, ok := schEndOpen(t, s, schUsable(t, apex, schSec(51)), open, schSec(52),
		rndChange(decide.RuleRecordSet, decide.OpResolve, apex))
	schWantJudged(t, "the next run, which ends the alert", moves, ok, false, nil)
	zcSerialRun(t, s, schSec(56), 2, 2, 0, true, nil)
	zcSerialRun(t, s, schSec(63), 1, 2, 1, false, nil)
	zcRound(t, s, "the round of the old serial", schSec(64), nil, nil)
	zcSerialRun(t, s, schSec(70), 2, 2, 1, false, nil)
	zcRound(t, s, "the round of the move back", schSec(71), nil, nil)
}

// An address that goes to a new serial and back shows no change once its
// moves are merged: within one round, and while its moves wait for the
// bound of the reports.
func TestAddressBackAtItsSerialShowsNoChange(t *testing.T) {
	t.Run("one round", func(t *testing.T) {
		s := rndNew(t)
		zcSerialRun(t, s, schSec(7), 2, 1, 1, false, nil)
		zcSerialRun(t, s, schSec(14), 1, 1, 1, false, nil)
		zcRound(t, s, "the round", schSec(15), nil, nil)
	})
	t.Run("held for the report", func(t *testing.T) {
		s := rndNew(t)
		zcSerialRun(t, s, schSec(7), 2, 2, 2, false, nil)
		zcRound(t, s, "the first round", schSec(8), nil, rndBoth(schT0, 1, schSec(7), 2))
		reported := schSec(9)
		zcSerialRun(t, s, schSec(21), 3, 2, 1, false, nil)
		zcRound(t, s, "the round of a new serial, held", schSec(22), nil, nil)
		zcSerialRun(t, s, schSec(35), 2, 2, 1, false, nil)
		zcRound(t, s, "the round of the move back", schSec(36), nil, nil)
		quiet := reported.Add(schIv.Other)
		_, moves, ok := schEnd(t, s, schSerialObs(t, quiet.Add(-time.Second), 2, 2), quiet)
		schWantJudged(t, "the quiet serial run one other-interval after the report", moves, ok, true, nil)
	})
}

// A serial that one address showed while its move waited for the report
// was never told: another address that moves to it has news, also when the
// first one went back.
func TestSerialShownWhileItsMoveWaitsIsStillNews(t *testing.T) {
	s := rndNew(t)
	zcSerialRun(t, s, schSec(7), 2, 2, 2, false, nil)
	zcRound(t, s, "the first round", schSec(8), nil, rndBoth(schT0, 1, schSec(7), 2))
	reported := schSec(9)
	zcSerialRun(t, s, schSec(21), 3, 2, 1, false, nil)
	zcRound(t, s, "the round of a new serial, held", schSec(22), nil, nil)
	zcSerialRun(t, s, schSec(35), 2, 3, 2, false, nil)
	zcRound(t, s, "the round in which the addresses swap", schSec(36), nil, nil)
	quiet := reported.Add(schIv.Other)
	_, moves, ok := schEnd(t, s, schSerialObs(t, quiet.Add(-time.Second), 2, 3), quiet)
	schWantJudged(t, "the quiet serial run one other-interval after the report", moves, ok, true,
		[]string{rndMove(2, schSec(21), 2, schSec(35), 3)})
}

// Two providers number the serials of one domain apart. A new serial at
// either one is news, above or below the serials of the other; a move back
// to a serial that was told is not.
func TestSerialsOfTwoProvidersAreNewsByValueNotByOrder(t *testing.T) {
	s := New(schBase(t), nil, schIv)
	schSettle(t, s, schSerialKey(t))
	zcSerialRun(t, s, schT0, 2026112401, 7, 0, true, nil)
	zcSerialRun(t, s, schSec(7), 2026112401, 8, 1, false, nil)
	zcRound(t, s, "the round of a new low serial", schSec(8), nil, []string{rndMove(2, schT0, 7, schSec(7), 8)})
	zcSerialRun(t, s, schSec(21), 2026112402, 7, 2, false, nil)
	zcRound(t, s, "the round of a new high serial and a move back, held", schSec(22), nil, nil)
	got, want := schMoveTexts(s.Flush(schSec(23))), []string{rndMove(1, schSec(7), 2026112401, schSec(21), 2026112402)}
	if !slices.Equal(got, want) {
		t.Errorf("Flush gave %q, want %q", got, want)
	}
}

// The serials known are bounded: one that no server gives any more is
// forgotten after knownSerials newer ones were told, and is news again. One
// that a server still gives is seen at every run and stays known.
func TestKnownSerialsAreBoundedAndTheServedOnesStay(t *testing.T) {
	s := rndNew(t)
	const first = 1000
	start := schSec(7)
	for i := range uint32(knownSerials) {
		zcSerialRun(t, s, start, first+i, 1, 1, false, nil) // ns2 keeps giving 1
		zcNoticeRound(t, s, start.Add(time.Second))
		start = start.Add(7 * time.Second)
	}
	last := uint32(first + knownSerials - 1)
	zcSerialRun(t, s, start, last, 1, 0, true, nil)
	zcSerialRun(t, s, start.Add(7*time.Second), 1, 1, 1, false, nil)
	zcRound(t, s, "the round of a move to the serial that ns2 gives", start.Add(8*time.Second), nil, nil)
	quiet := start.Add(14 * time.Second)
	zcSerialRun(t, s, quiet, 1, 1, 0, true, nil)
	zcSerialRun(t, s, start.Add(21*time.Second), first, 1, 1, false, nil)
	zcRound(t, s, "the round of a move to the oldest serial told", start.Add(22*time.Second), nil,
		[]string{rndMove(1, quiet, 1, start.Add(21*time.Second), first)})
}

// The bound is exact. Beside serial 1, which ns2 keeps giving, 63 serials
// told fill known to its 64 places and all stay; a 64th told pushes the
// oldest out and keeps the next one.
func TestKnownSerialsHoldExactlyTheBound(t *testing.T) {
	const first = 1000
	tell := func(t *testing.T, n uint32) (*Schedule, time.Time) {
		t.Helper()
		s := rndNew(t)
		start := schSec(7)
		for i := range n {
			zcSerialRun(t, s, start, first+i, 1, 1, false, nil)
			zcNoticeRound(t, s, start.Add(time.Second))
			start = start.Add(7 * time.Second)
		}
		zcSerialRun(t, s, start, first+n-1, 1, 0, true, nil)
		return s, start.Add(7 * time.Second)
	}
	t.Run("the 64th place", func(t *testing.T) {
		s, start := tell(t, knownSerials-1)
		zcSerialRun(t, s, start, first, 1, 1, false, nil)
		zcRound(t, s, "the round of a move to the oldest serial told", start.Add(time.Second), nil, nil)
	})
	t.Run("one past the bound", func(t *testing.T) {
		s, start := tell(t, knownSerials)
		zcSerialRun(t, s, start, first+1, 1, 1, false, nil)
		zcRound(t, s, "the round of a move to the second serial told", start.Add(time.Second), nil, nil)
		quiet := start.Add(7 * time.Second)
		zcSerialRun(t, s, quiet, first+1, 1, 0, true, nil)
		zcSerialRun(t, s, start.Add(14*time.Second), first, 1, 1, false, nil)
		zcRound(t, s, "the round of a move to the oldest serial told", start.Add(15*time.Second), nil,
			[]string{rndMove(1, quiet, first+1, start.Add(14*time.Second), first)})
	})
}

// An address whose merged moves hold one move to a new serial and one to a
// known serial has news, whichever came first. In a round with no notice, a
// move joins only when it shows no other change, so the news that comes
// last goes to a serial that ns2 already moved to in the round.
func TestMergedMoveIsNewsWhenOneOfItsMovesIs(t *testing.T) {
	newRound := func(t *testing.T) *Schedule {
		s := New(schBase(t), nil, schIv)
		schSettle(t, s, schSerialKey(t))
		zcSerialRun(t, s, schT0, 1, 5, 0, true, nil) // known: 1 and 5
		return s
	}
	t.Run("news first", func(t *testing.T) {
		s := newRound(t)
		zcSerialRun(t, s, schSec(7), 2, 5, 1, false, nil)
		zcSerialRun(t, s, schSec(14), 5, 5, 1, false, nil)
		zcRound(t, s, "the round of both moves", schSec(15), nil, []string{rndMove(1, schT0, 1, schSec(14), 5)})
	})
	t.Run("news last", func(t *testing.T) {
		s := newRound(t)
		zcSerialRun(t, s, schSec(7), 5, 2, 2, false, nil)
		zcSerialRun(t, s, schSec(14), 2, 2, 1, false, nil)
		zcRound(t, s, "the round of both moves", schSec(15), nil,
			[]string{rndMove(1, schT0, 1, schSec(14), 2), rndMove(2, schT0, 5, schSec(7), 2)})
	})
}

// A serial that one address shows for the first time does not make the move
// of another address to it, in the same run, old.
func TestFirstSightInTheRunOfAMoveLeavesTheMoveNews(t *testing.T) {
	s := New(schBase(t), nil, schIv)
	schSettle(t, s, schSerialKey(t))
	zcSerialRun(t, s, schT0, 0, 1, 0, true, nil)
	zcSerialRun(t, s, schSec(7), 2, 2, 1, false, nil)
	zcRound(t, s, "the round", schSec(8), nil, []string{rndMove(2, schT0, 1, schSec(7), 2)})
}

// ---- The serial seen unchanged ----

// A serial run shows the zone unchanged when it has a usable answer and no
// move, and no earlier move waits in a round, for the next run of a check, or
// for its report. That is the last OK time of the zone-changed alert, also at
// a run that Judged does not call ok, as one soon after a report.
func TestQuietSerialRunNeedsNoMoveThatWaits(t *testing.T) {
	quiet := func(s *Schedule, what string, at int, s1, s2 uint32, want bool) {
		t.Helper()
		if r, _, _ := schEnd(t, s, schSerialObs(t, schSec(at), s1, s2), schSec(at+1)); r.Quiet != want {
			t.Errorf("%s: Quiet %v, want %v", what, r.Quiet, want)
		}
	}
	quiet(New(schBase(t), nil, schIv), "the first serial run", 0, 1, 1, true)

	s := schMoved(t)
	quiet(s, "a quiet run while the round runs", 9, 2, 2, false)
	zcRound(t, s, "the round", schSec(10), nil, schBothMoved)
	quiet(s, "a quiet run soon after the report", 20, 2, 2, true)
	quiet(s, "a run with a move", 25, 3, 3, false)
	zcRound(t, s, "the round held by the bound of reports", schSec(27), nil, nil)
	quiet(s, "a quiet run while the moves wait for their report", 30, 3, 3, false)
	quiet(s, "a run with no usable answer", 35, 0, 0, false)
	quiet(s, "the quiet run that reports the held moves", 400, 3, 3, false)
	quiet(s, "the next quiet run", 410, 3, 3, true)

	quiet(zcWaiting(t, decide.RuleRecordSet), "a quiet run while the moves wait for the next run of a check", 20, 2, 2, false)
}
