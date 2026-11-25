package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Opsek/osk-dns-watcher/internal/config"
	"github.com/Opsek/osk-dns-watcher/internal/decide"
	"github.com/Opsek/osk-dns-watcher/internal/deliver"
	"github.com/Opsek/osk-dns-watcher/internal/httpclient"
	"github.com/Opsek/osk-dns-watcher/internal/store"
)

// gapAt is when the services of these tests start. Each beat is given as a
// time, so no test waits for a clock and every gap is exact.
var gapAt = time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)

// gapService is a running service with no domain and one Slack channel of
// minimum critical, started at start, with the limit of the down notice
// that osk-dns-watcher itself uses.
func gapService(t *testing.T, start time.Time) (m *monitor, out *runOutput, state string) {
	t.Helper()
	runSet(t, &downNotice, downNoticeDefault)
	state = filepath.Join(t.TempDir(), "state")
	s, err := store.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	out = &runOutput{strict: true}
	m = &monitor{
		cfg:      &config.Config{HistoryDays: 90},
		store:    s,
		channels: []deliver.Channel{deliver.NewSlack(httpclient.New(nil, nil), runDeadURL, decide.SeverityCritical)},
		out:      newLogger(out, logLines),
	}
	if err := m.startBeat(start); err != nil {
		t.Fatal(err)
	}
	return m, out, state
}

// gapBeats gives m a beat at each of the times, as its writer does.
func gapBeats(t *testing.T, m *monitor, beats ...time.Time) {
	t.Helper()
	for _, at := range beats {
		if err := m.tick(at); err != nil {
			t.Fatal(err)
		}
	}
}

// gapEnd closes the log and the store of m and gives the lines that tell a
// down time, and the down notices in the store.
func gapEnd(t *testing.T, m *monitor, out *runOutput, state string) ([]string, []store.Notice) {
	t.Helper()
	m.out.close(time.Second)
	if err := m.store.Close(); err != nil {
		t.Fatal(err)
	}
	return gapLines(t, out), svcNotices(t, state, store.NoticeDown)
}

func gapLines(t *testing.T, out *runOutput) []string {
	t.Helper()
	out.check(t)
	var down []string
	for _, l := range out.all() {
		if l.event == "down" || l.event == "down:" || strings.HasPrefix(l.text, "notice down ") {
			down = append(down, l.text)
		}
	}
	return down
}

// A host that slept, or a process that was paused, between two beats ran no
// check in that time. The next beat tells the gap as a start tells its
// down time: one line, and one down notice to every channel.
func TestRunGapOfMinutesSendsOneDownNotice(t *testing.T) {
	m, out, state := gapService(t, gapAt)
	asleep := gapAt.Add(10 * time.Second)
	awake := asleep.Add(37 * time.Minute)
	gapBeats(t, m, asleep, awake, awake.Add(10*time.Second), awake.Add(20*time.Second))
	lines, notices := gapEnd(t, m, out, state)
	want := []string{"down since 2026-11-24T10:00:10Z for 37m0s", "notice down - to 1 channels"}
	if !slices.Equal(lines, want) {
		t.Errorf("a gap of 37 min printed %q, want %q", lines, want)
	}
	if len(notices) != 1 {
		t.Fatalf("the store holds %d down notices, want 1", len(notices))
	}
	n := notices[0]
	if last, back := svcDownLines(t, n); !last.Equal(asleep) || !back.Equal(awake) || !n.At.Equal(awake) {
		t.Errorf("the down notice gives the last beat %s and back at %s at %s, want %s, %s and %s",
			last, back, n.At, asleep, awake, awake)
	}
	head, _, _ := strings.Cut(deliver.NoticeText(n), "\n")
	if want := ":warning: *DOWN* · osk-dns-watcher did not run for 37 min"; head != want {
		t.Errorf("the down notice starts %q, want %q", head, want)
	}
	rows, err := svcReader(t, state).NoticeRows(n.ID)
	if err != nil || len(rows) != 1 || rows[0].Channel != "slack" {
		t.Errorf("the rows of the down notice are %+v, error %v; want one for slack", rows, err)
	}
}

// Beats come every 10 s; a gap shorter than a minute tells nothing, from a
// minute on it is told.
func TestRunGapUnderAMinuteIsNoDownTime(t *testing.T) {
	for _, c := range []struct {
		gap  time.Duration
		want []string
	}{
		{59 * time.Second, nil},
		{time.Minute, []string{"down since 2026-11-24T10:00:00Z for 1m0s", "notice down - to 1 channels"}},
	} {
		t.Run(c.gap.String(), func(t *testing.T) {
			m, out, state := gapService(t, gapAt)
			gapBeats(t, m, gapAt.Add(c.gap), gapAt.Add(c.gap+10*time.Second))
			lines, notices := gapEnd(t, m, out, state)
			if !slices.Equal(lines, c.want) || len(notices) != len(c.want)/2 {
				t.Errorf("a gap of %v printed %q and stored %d down notices, want %q and %d",
					c.gap, lines, len(notices), c.want, len(c.want)/2)
			}
		})
	}
}

// A clock set back makes the stored beat lie ahead of it. That tells no
// down time, as at a start: one plain line and no notice. The beat of the
// new time is stored, so the next beat is steady again.
func TestRunGapClockSetBackGivesNoDownTime(t *testing.T) {
	m, out, state := gapService(t, gapAt)
	back := gapAt.Add(-time.Hour)
	gapBeats(t, m, back, back.Add(10*time.Second), back.Add(20*time.Second))
	lines, notices := gapEnd(t, m, out, state)
	want := []string{"down: the stored time 2026-11-24T10:00:00Z is ahead of the clock; the down time is not known"}
	if !slices.Equal(lines, want) || len(notices) != 0 {
		t.Errorf("a clock set back printed %q and stored %d down notices, want %q and none", lines, len(notices), want)
	}
}

func TestRunGapSteadyBeatsGiveNoDownTime(t *testing.T) {
	m, out, state := gapService(t, gapAt)
	for i := range 360 {
		gapBeats(t, m, gapAt.Add(time.Duration(i+1)*beatEvery))
	}
	lines, notices := gapEnd(t, m, out, state)
	if len(lines) != 0 || len(notices) != 0 {
		t.Errorf("an hour of steady beats printed %q and stored %d down notices, want none", lines, len(notices))
	}
}

// The beat of a clean stop is a beat too: a gap before it is told then,
// or the next start would see only the time from the stop. The stop reads
// the clock itself, so the service starts a gap before now.
func TestRunGapBeforeAStopIsTold(t *testing.T) {
	for _, c := range []struct {
		gap     time.Duration
		notices int
	}{{37 * time.Minute, 1}, {30 * time.Second, 0}} {
		t.Run(c.gap.String(), func(t *testing.T) {
			m, out, state := gapService(t, time.Now().Add(-c.gap))
			if code := m.stop(nil); code != 0 {
				t.Fatalf("the stop gave %d, want 0", code)
			}
			lines := gapLines(t, out)
			notices := svcNotices(t, state, store.NoticeDown)
			if len(notices) != c.notices || len(lines) != 2*c.notices {
				t.Errorf("a stop %v after the last beat printed %q and stored %d down notices, want %d",
					c.gap, lines, len(notices), c.notices)
			}
		})
	}
}
