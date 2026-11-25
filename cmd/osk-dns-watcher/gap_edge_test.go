package main

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Opsek/osk-dns-watcher/internal/alert"
	"github.com/Opsek/osk-dns-watcher/internal/config"
	"github.com/Opsek/osk-dns-watcher/internal/decide"
	"github.com/Opsek/osk-dns-watcher/internal/deliver"
	"github.com/Opsek/osk-dns-watcher/internal/httpclient"
	"github.com/Opsek/osk-dns-watcher/internal/store"
)

// edgeMonitor opens the store in state for a service with the one channel c
// and no domain. Unlike gapService it leaves downNotice as the test set it.
func edgeMonitor(t *testing.T, state string, c deliver.Channel) (*monitor, *runOutput) {
	t.Helper()
	s, err := store.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	out := &runOutput{strict: true}
	return &monitor{
		cfg:      &config.Config{HistoryDays: 90},
		store:    s,
		channels: []deliver.Channel{c},
		out:      newLogger(out, logLines),
	}, out
}

func edgeSlack() deliver.Channel {
	return deliver.NewSlack(httpclient.New(nil, nil), runDeadURL, decide.SeverityCritical)
}

// edgeNoName is a channel whose rows the store refuses, so a notice to it
// cannot be stored while the beat still can.
type edgeNoName struct{}

func (edgeNoName) Name() string                                 { return "" }
func (edgeNoName) MinSeverity() decide.Severity                 { return decide.SeverityCritical }
func (edgeNoName) Message(alert.Event) []byte                   { return []byte("x") }
func (edgeNoName) Notice(store.Notice) []byte                   { return []byte("x") }
func (edgeNoName) Send(context.Context, []byte) deliver.Outcome { return deliver.Outcome{} }

// The tests of the package send every down time of a start to the channels.
// A running service keeps its own limit of a minute between two beats, or
// each beat would send a down notice.
func TestRunGapLimitHoldsWhenTheStartLimitIsShorter(t *testing.T) {
	runSet(t, &downNotice, 0)
	state := filepath.Join(t.TempDir(), "state")
	m, out := edgeMonitor(t, state, edgeSlack())
	if err := m.startBeat(gapAt); err != nil {
		t.Fatal(err)
	}
	short := gapAt.Add(20*time.Second + 59*time.Second)
	gapBeats(t, m, gapAt.Add(10*time.Second), gapAt.Add(20*time.Second), short, short.Add(time.Minute))
	lines, notices := gapEnd(t, m, out, state)
	want := []string{"down since 2026-11-24T10:01:19Z for 1m0s", "notice down - to 1 channels"}
	if !slices.Equal(lines, want) || len(notices) != 1 {
		t.Errorf("beats 10 s, 59 s and 60 s apart printed %q and stored %d down notices, want %q and 1",
			lines, len(notices), want)
	}
}

// A start that tells a down time stores its own beat, so the first beat
// after it tells nothing more.
func TestRunGapFirstBeatAfterADownStartTellsNothingMore(t *testing.T) {
	runSet(t, &downNotice, downNoticeDefault)
	state := filepath.Join(t.TempDir(), "state")
	s, err := store.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Beat(gapAt.Add(-37*time.Minute), nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	m, out := edgeMonitor(t, state, edgeSlack())
	if err := m.startBeat(gapAt); err != nil {
		t.Fatal(err)
	}
	gapBeats(t, m, gapAt.Add(10*time.Second), gapAt.Add(20*time.Second))
	lines, notices := gapEnd(t, m, out, state)
	want := []string{"down since 2026-11-24T09:23:00Z for 37m0s", "notice down - to 1 channels"}
	if !slices.Equal(lines, want) || len(notices) != 1 {
		t.Errorf("a start after 37 min down and two beats printed %q and stored %d down notices, want %q and 1",
			lines, len(notices), want)
	}
}

// Each gap of a host that sleeps again and again is told once, with its own
// times, and the steady beats between the gaps tell nothing.
func TestRunGapEachOfManyGapsIsToldOnce(t *testing.T) {
	m, out, state := gapService(t, gapAt)
	at := gapAt
	var want [][2]time.Time
	for _, gap := range []time.Duration{5 * time.Minute, 2 * time.Hour, 61 * time.Second} {
		for range 3 {
			at = at.Add(10 * time.Second)
			gapBeats(t, m, at)
		}
		last := at
		at = at.Add(gap)
		gapBeats(t, m, at)
		want = append(want, [2]time.Time{last, at})
	}
	lines, notices := gapEnd(t, m, out, state)
	if len(lines) != 2*len(want) || len(notices) != len(want) {
		t.Fatalf("three gaps printed %q and stored %d down notices, want 6 lines and 3", lines, len(notices))
	}
	for i, n := range notices {
		if last, back := svcDownLines(t, n); !last.Equal(want[i][0]) || !back.Equal(want[i][1]) {
			t.Errorf("down notice %d gives the last beat %s and back at %s, want %s and %s",
				i, last, back, want[i][0], want[i][1])
		}
	}
}

// A clock set back by less than the time since the last beat leaves the
// stored beat behind it: nothing to tell. Set back by more, it gives the
// plain line once, and the beats after it are steady.
func TestRunGapClockSetBackALittle(t *testing.T) {
	for _, c := range []struct {
		back time.Duration
		want []string
	}{
		{5 * time.Second, nil},
		{30 * time.Second, []string{"down: the stored time 2026-11-24T10:00:10Z is ahead of the clock; the down time is not known"}},
	} {
		t.Run(c.back.String(), func(t *testing.T) {
			m, out, state := gapService(t, gapAt)
			at := gapAt.Add(10 * time.Second)
			gapBeats(t, m, at)
			at = at.Add(10*time.Second - c.back)
			gapBeats(t, m, at, at.Add(10*time.Second), at.Add(20*time.Second))
			lines, notices := gapEnd(t, m, out, state)
			if !slices.Equal(lines, c.want) || len(notices) != 0 {
				t.Errorf("a clock set back %v printed %q and stored %d down notices, want %q and none",
					c.back, lines, len(notices), c.want)
			}
		})
	}
}

// A crash after the down notice of a gap and before the beat leaves the beat
// before the gap. The next start tells the gap again, up to the start, so a
// crash never loses it.
func TestRunGapCrashAfterTheNoticeTellsTheGapAgain(t *testing.T) {
	runSet(t, &downNotice, downNoticeDefault)
	state := filepath.Join(t.TempDir(), "state")
	m, out := edgeMonitor(t, state, edgeSlack())
	if err := m.startBeat(gapAt); err != nil {
		t.Fatal(err)
	}
	asleep := gapAt.Add(10 * time.Second)
	awake := asleep.Add(37 * time.Minute)
	gapBeats(t, m, asleep)
	if err := m.tellDown(awake, gapNotice); err != nil {
		t.Fatal(err)
	}
	m.out.close(time.Second)
	if err := m.store.Close(); err != nil {
		t.Fatal(err)
	}
	out.check(t)
	again, againOut := edgeMonitor(t, state, edgeSlack())
	restart := awake.Add(time.Minute)
	if err := again.startBeat(restart); err != nil {
		t.Fatal(err)
	}
	_, notices := gapEnd(t, again, againOut, state)
	if len(notices) != 2 {
		t.Fatalf("a crash between the down notice and the beat left %d down notices after the restart, want 2", len(notices))
	}
	if last, back := svcDownLines(t, notices[1]); !last.Equal(asleep) || !back.Equal(restart) {
		t.Errorf("the down notice of the restart gives the last beat %s and back at %s, want %s and %s",
			last, back, asleep, restart)
	}
}

// A down notice that the store refuses stops the service with an error. The
// gap must still reach the channels at the next start, so the stop must not
// put its own beat over the beat before the gap.
func TestRunGapNoticeThatFailsToStoreIsToldAtTheNextStart(t *testing.T) {
	runSet(t, &downNotice, downNoticeDefault)
	state := filepath.Join(t.TempDir(), "state")
	m, out := edgeMonitor(t, state, edgeNoName{})
	if err := m.startBeat(time.Now().Add(-37 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	err := m.tick(time.Now())
	if err == nil {
		t.Fatal("the down notice to a channel that the store refuses was stored")
	}
	if code := m.stop(err); code != 1 {
		t.Fatalf("the stop after the error gave %d, want 1", code)
	}
	out.check(t)
	again, againOut := edgeMonitor(t, state, edgeSlack())
	if err := again.startBeat(time.Now()); err != nil {
		t.Fatal(err)
	}
	lines, notices := gapEnd(t, again, againOut, state)
	if len(notices) != 1 {
		t.Errorf("a gap of 37 min whose down notice failed to store gave %d down notices at the next start, want 1; the start printed %q",
			len(notices), lines)
	}
}
