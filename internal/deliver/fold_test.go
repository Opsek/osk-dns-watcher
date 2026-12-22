package deliver_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Opsek/osk-dns-watcher/internal/alert"
	"github.com/Opsek/osk-dns-watcher/internal/decide"
	"github.com/Opsek/osk-dns-watcher/internal/deliver"
	"github.com/Opsek/osk-dns-watcher/internal/dnswire"
	"github.com/Opsek/osk-dns-watcher/internal/observe/obs"
	"github.com/Opsek/osk-dns-watcher/internal/store"
)

// fldW is the window of the tests, as the service has it.
const fldW = time.Minute

const fldShow = "To see one in full, run `./osk-dns-watcher show` with its number."

// fldSlack is a Slack test server that keeps each body it gets and answers
// each with the next status of its list, 200 once the list is empty.
type fldSlack struct {
	mu       sync.Mutex
	bodies   []string
	statuses []int
	ch       *deliver.Slack
}

func fldNewSlack(t *testing.T, statuses ...int) *fldSlack {
	t.Helper()
	f := &fldSlack{statuses: statuses}
	srv, client := dlvServer(t, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		f.mu.Lock()
		f.bodies = append(f.bodies, string(body))
		status := http.StatusOK
		if len(f.statuses) > 0 {
			status, f.statuses = f.statuses[0], f.statuses[1:]
		}
		f.mu.Unlock()
		w.WriteHeader(status)
	})
	f.ch = deliver.NewSlack(client, srv.URL+"/services/T0/B0/fld", decide.SeverityLow)
	return f
}

// sent gives the bodies that the server got so far.
func (f *fldSlack) sent() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.bodies)
}

// fldText gives the text of a Slack body.
func fldText(t *testing.T, body string) string {
	t.Helper()
	var m struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("the Slack body %q: %v", body, err)
	}
	return m.Text
}

// fldEvent is an event of a new check-failing alert of name, a name of
// domain.
func fldEvent(t testing.TB, domain, name string, kind alert.EventKind, sev decide.Severity) alert.Event {
	a := alert.Alert{Open: kind != alert.EventResolve, Rule: decide.RuleCheckFailing, Severity: sev, Peak: sev,
		Check: obs.RecordsKey(dlvName(t, domain), dlvName(t, name), dnswire.TypeA), Value: "no usable answer for 15 min",
		Opened: dlvOpened, LastClean: dlvLastClean, Noticed: dlvOpened}
	if kind == alert.EventResolve {
		a.Resolved = dlvResolved
	}
	return alert.Event{Kind: kind, Alert: a, Was: sev, At: dlvOpened}
}

func fldQuiet(t testing.TB, domain, name string) alert.Event {
	return fldEvent(t, domain, name, alert.EventOpen, decide.SeverityMedium)
}

// fldAdd stores each event as a new alert with a row for c, made at at, and
// gives the rows that are due at at.
func fldAdd(t *testing.T, s *store.Store, c deliver.Channel, at time.Time, events ...alert.Event) []store.Row {
	t.Helper()
	for _, e := range events {
		if err := s.Apply(e.Alert.Check, false, at, deliver.Writes([]alert.Event{e}, []deliver.Channel{c})); err != nil {
			t.Fatal(err)
		}
	}
	return fldDue(t, s, at)
}

func fldDue(t *testing.T, s *store.Store, at time.Time) []store.Row {
	t.Helper()
	rows, err := s.Due("slack", at)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func fldPass(t *testing.T, s *store.Store, c deliver.Channel, windows map[string]time.Time, w time.Duration, now time.Time) []deliver.Attempt {
	t.Helper()
	attempts, err := deliver.FoldPass(context.Background(), s, c, windows, w, now)
	if err != nil {
		t.Fatalf("FoldPass: %v", err)
	}
	return attempts
}

// fldLine is the list line of a row, as the fold writes it.
func fldLine(r store.Row) string {
	return "alert " + strconv.FormatInt(r.Alert, 10) + " " + r.Label
}

// fldFold is the text of a fold message: the head's own text, when there is
// one, then the list.
func fldFold(t *testing.T, head *store.Row, header string, listed ...store.Row) string {
	t.Helper()
	var parts []string
	if head != nil {
		parts = append(parts, fldText(t, string(head.Body)))
	}
	lines := []string{header + ":", "", "```"}
	for _, r := range listed {
		lines = append(lines, fldLine(r))
	}
	lines = append(lines, "```", "", fldShow)
	return strings.Join(append(parts, strings.Join(lines, "\n")), "\n\n")
}

// fldIDs gives the rows of the attempts, in order, and their states.
func fldIDs(attempts []deliver.Attempt) (ids []int64, states []store.RowState) {
	for _, a := range attempts {
		ids, states = append(ids, a.Row.ID), append(states, a.Done.State)
	}
	return ids, states
}

func fldRowIDs(rows ...store.Row) []int64 {
	var ids []int64
	for _, r := range rows {
		ids = append(ids, r.ID)
	}
	return ids
}

// With no window open, the quiet rows of one domain go at once as one
// message: the text of the head, then the others by number. A group of one
// row goes as its stored body. Each accepted message opens a window of its
// domain.
func TestFoldSendsTheFirstGroupAtOnce(t *testing.T) {
	s, _ := dlvStore(t)
	f := fldNewSlack(t)
	rows := fldAdd(t, s, f.ch, dlvLater,
		fldQuiet(t, "corp.test.", "www.corp.test."),
		fldEvent(t, "shop.test.", "www.shop.test.", alert.EventOpen, decide.SeverityLow),
		fldEvent(t, "corp.test.", "mail.corp.test.", alert.EventOpen, decide.SeverityLow))
	windows := map[string]time.Time{}
	attempts := fldPass(t, s, f.ch, windows, fldW, dlvLater)

	sent := f.sent()
	if len(sent) != 2 {
		t.Fatalf("%d messages, want 2: %q", len(sent), sent)
	}
	want := fldText(t, string(rows[0].Body)) + "\n\n" + "and 1 more about `corp.test.`:\n\n```\n" +
		"alert " + strconv.FormatInt(rows[2].Alert, 10) + " open low check-failing records mail.corp.test. A\n```\n\n" +
		"To see one in full, run `./osk-dns-watcher show` with its number."
	if got := fldText(t, sent[0]); got != want {
		t.Errorf("the first message:\n%s\nwant:\n%s", got, want)
	}
	if sent[1] != string(rows[1].Body) {
		t.Errorf("the message of shop.test. is %q, want its stored body %q", sent[1], rows[1].Body)
	}
	ids, states := fldIDs(attempts)
	if !slices.Equal(ids, fldRowIDs(rows[0], rows[2], rows[1])) || slices.ContainsFunc(states, func(s store.RowState) bool { return s != store.RowSent }) {
		t.Errorf("attempts %v %v, want the head, its list and shop.test., each sent", ids, states)
	}
	if want := map[string]time.Time{"corp.test.": dlvLater.Add(fldW), "shop.test.": dlvLater.Add(fldW)}; !fldSame(windows, want) {
		t.Errorf("windows %v, want %v", windows, want)
	}
	if rest := fldDue(t, s, dlvLater.Add(2*time.Hour)); len(rest) != 0 {
		t.Errorf("rows still pending: %v", fldRowIDs(rest...))
	}
}

func fldSame(a, b map[string]time.Time) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || !w.Equal(v) {
			return false
		}
	}
	return true
}

// While a window of the domain is open, its quiet rows wait in the store,
// with no attempt, until the end of the window; then they go as one message
// and open the next window. The window of another domain does not hold them.
func TestFoldHoldsAGroupUntilTheWindowEnds(t *testing.T) {
	s, _ := dlvStore(t)
	f := fldNewSlack(t)
	end := dlvLater.Add(20 * time.Second)
	rows := fldAdd(t, s, f.ch, dlvLater,
		fldQuiet(t, "corp.test.", "www.corp.test."),
		fldEvent(t, "corp.test.", "mail.corp.test.", alert.EventResolve, decide.SeverityHigh))
	windows := map[string]time.Time{"corp.test.": end, "shop.test.": dlvLater.Add(fldW)}
	if attempts := fldPass(t, s, f.ch, windows, fldW, dlvLater); len(attempts) != 0 || len(f.sent()) != 0 {
		t.Fatalf("%d attempts and %d messages in an open window, want none", len(attempts), len(f.sent()))
	}
	if due := fldDue(t, s, end.Add(-time.Nanosecond)); len(due) != 0 {
		t.Errorf("rows due before the end of the window: %v", fldRowIDs(due...))
	}
	held := fldDue(t, s, end)
	if len(held) != 2 || !held[0].NextAt.Equal(end) || !held[1].NextAt.Equal(end) || held[0].Attempts != 0 || held[1].Attempts != 0 {
		t.Errorf("the held rows are %+v, want both with the next try %v and no attempt", held, end)
	}
	if !windows["corp.test."].Equal(end) {
		t.Errorf("the window moved to %v", windows["corp.test."])
	}

	attempts := fldPass(t, s, f.ch, windows, fldW, end)
	sent := f.sent()
	if len(sent) != 1 || fldText(t, sent[0]) != fldFold(t, &rows[0], "and 1 more about `corp.test.`", rows[1]) || len(attempts) != 2 {
		t.Errorf("at the end of the window: %d attempts and the messages %q, want one fold of both", len(attempts), sent)
	}
	if !windows["corp.test."].Equal(end.Add(fldW)) {
		t.Errorf("the next window ends at %v, want %v", windows["corp.test."], end.Add(fldW))
	}
}

// A high or critical open, update, escalate or reminder goes in the pass in
// which it is due, alone, as its stored body, with a window of its domain
// open or not, and it neither opens nor moves a window.
func TestFoldSendsALoudRowAtOnceAlone(t *testing.T) {
	for _, open := range []bool{false, true} {
		t.Run(map[bool]string{false: "no window", true: "a window open"}[open], func(t *testing.T) {
			s, _ := dlvStore(t)
			f := fldNewSlack(t)
			var events []alert.Event
			for i, kind := range []alert.EventKind{alert.EventOpen, alert.EventUpdate, alert.EventEscalate, alert.EventReminder} {
				for _, sev := range []decide.Severity{decide.SeverityHigh, decide.SeverityCritical} {
					name := fmt.Sprintf("h%d-%d.corp.test.", i, sev)
					events = append(events, fldEvent(t, "corp.test.", name, kind, sev))
				}
			}
			if open {
				events = append(events[:3], append([]alert.Event{fldQuiet(t, "corp.test.", "q.corp.test.")}, events[3:]...)...)
			}
			rows := fldAdd(t, s, f.ch, dlvLater, events...)
			windows := map[string]time.Time{}
			if open {
				windows["corp.test."] = dlvLater.Add(30 * time.Second)
			}
			before := map[string]time.Time{}
			for k, v := range windows {
				before[k] = v
			}
			attempts := fldPass(t, s, f.ch, windows, fldW, dlvLater)
			loud := slices.DeleteFunc(slices.Clone(rows), func(r store.Row) bool { return r.Severity < decide.SeverityHigh })
			var want []string
			for _, r := range loud {
				want = append(want, string(r.Body))
			}
			if got := f.sent(); !slices.Equal(got, want) {
				t.Errorf("the messages:\n%q\nwant each loud row alone, as stored, in id order:\n%q", got, want)
			}
			if ids, _ := fldIDs(attempts); !slices.Equal(ids, fldRowIDs(loud...)) {
				t.Errorf("attempts of the rows %v, want %v", ids, fldRowIDs(loud...))
			}
			if !fldSame(windows, before) {
				t.Errorf("the windows are %v, want them as they were: %v", windows, before)
			}
		})
	}
}

// A group that holds a row that was tried before goes at once, in an open
// window too, with the rows of a first try; the window does not move.
func TestFoldRetryNeverWaits(t *testing.T) {
	s, _ := dlvStore(t)
	f := fldNewSlack(t)
	rows := fldAdd(t, s, f.ch, dlvLater, fldQuiet(t, "corp.test.", "www.corp.test."))
	if err := s.Record(rows[0].ID, store.Done{State: store.RowPending, Attempts: 1, NextAt: dlvLater, Reason: "status 503", At: dlvLater}); err != nil {
		t.Fatal(err)
	}
	rows = fldAdd(t, s, f.ch, dlvLater, fldEvent(t, "corp.test.", "mail.corp.test.", alert.EventOpen, decide.SeverityLow))
	end := dlvLater.Add(30 * time.Second)
	windows := map[string]time.Time{"corp.test.": end}
	attempts := fldPass(t, s, f.ch, windows, fldW, dlvLater)
	sent := f.sent()
	if len(sent) != 1 || fldText(t, sent[0]) != fldFold(t, &rows[0], "and 1 more about `corp.test.`", rows[1]) {
		t.Errorf("the messages %q, want one fold of the retry and the new row", sent)
	}
	if _, states := fldIDs(attempts); !slices.Equal(states, []store.RowState{store.RowSent, store.RowSent}) {
		t.Errorf("states %v, want both sent", states)
	}
	if !windows["corp.test."].Equal(end) {
		t.Errorf("the open window moved to %v", windows["corp.test."])
	}
}

// The head is the first row by severity, medium before low before a
// resolve, and by id among equals; the list keeps that order.
func TestFoldHeadIsTheMostSevere(t *testing.T) {
	s, _ := dlvStore(t)
	f := fldNewSlack(t)
	rows := fldAdd(t, s, f.ch, dlvLater,
		fldEvent(t, "corp.test.", "a.corp.test.", alert.EventResolve, decide.SeverityCritical),
		fldEvent(t, "corp.test.", "b.corp.test.", alert.EventOpen, decide.SeverityLow),
		fldEvent(t, "corp.test.", "c.corp.test.", alert.EventReminder, decide.SeverityMedium),
		fldEvent(t, "corp.test.", "d.corp.test.", alert.EventUpdate, decide.SeverityMedium),
		fldEvent(t, "corp.test.", "e.corp.test.", alert.EventEscalate, decide.SeverityLow))
	attempts := fldPass(t, s, f.ch, map[string]time.Time{}, fldW, dlvLater)
	sent := f.sent()
	want := fldFold(t, &rows[2], "and 4 more about `corp.test.`", rows[3], rows[1], rows[4], rows[0])
	if len(sent) != 1 || fldText(t, sent[0]) != want {
		t.Fatalf("the messages %q, want one:\n%s", sent, want)
	}
	if ids, _ := fldIDs(attempts); !slices.Equal(ids, fldRowIDs(rows[2], rows[3], rows[1], rows[4], rows[0])) {
		t.Errorf("attempts of the rows %v, want the head, then the list", ids)
	}
}

// A message that Slack does not accept opens no window. Its rows wait for
// their next try together, and then fold again at once, also in a window
// that a later message opened.
func TestFoldFailedSendOpensNoWindow(t *testing.T) {
	s, _ := dlvStore(t)
	f := fldNewSlack(t, http.StatusServiceUnavailable)
	rows := fldAdd(t, s, f.ch, dlvLater, fldQuiet(t, "corp.test.", "www.corp.test."), fldQuiet(t, "corp.test.", "mail.corp.test."))
	windows := map[string]time.Time{}
	attempts := fldPass(t, s, f.ch, windows, fldW, dlvLater)
	if _, states := fldIDs(attempts); !slices.Equal(states, []store.RowState{store.RowPending, store.RowPending}) || len(windows) != 0 {
		t.Fatalf("after a 503: states %v and windows %v, want both pending and none", states, windows)
	}
	later := dlvLater.Add(time.Second)
	fresh := fldAdd(t, s, f.ch, later, fldQuiet(t, "corp.test.", "ftp.corp.test."))
	if len(fresh) != 1 {
		t.Fatalf("due a second later: %v, want only the new row", fldRowIDs(fresh...))
	}
	fldPass(t, s, f.ch, windows, fldW, later)
	if sent := f.sent(); len(sent) != 2 || sent[1] != string(fresh[0].Body) || !windows["corp.test."].Equal(later.Add(fldW)) {
		t.Fatalf("the messages %q and windows %v, want the new row alone, which opens a window", sent, windows)
	}
	retry := dlvLater.Add(deliver.Delay(1))
	due := fldDue(t, s, retry)
	if !slices.Equal(fldRowIDs(due...), fldRowIDs(rows...)) {
		t.Fatalf("due at the next try: %v, want the two failed rows", fldRowIDs(due...))
	}
	fldPass(t, s, f.ch, windows, fldW, retry)
	if sent := f.sent(); len(sent) != 3 || fldText(t, sent[2]) != fldFold(t, &due[0], "and 1 more about `corp.test.`", due[1]) {
		t.Errorf("the messages %q, want the failed rows folded again at their next try", sent)
	}
}

// A notice goes alone, at once, as its stored body, in an open window of its
// domain too, and touches no window.
func TestFoldNoticesGoAloneAndLeaveTheWindow(t *testing.T) {
	for _, windows := range []map[string]time.Time{{}, {"corp.test.": dlvLater.Add(30 * time.Second)}} {
		s, _ := dlvStore(t)
		f := fldNewSlack(t)
		before := map[string]time.Time{}
		for k, v := range windows {
			before[k] = v
		}
		quiet := fldAdd(t, s, f.ch, dlvLater, fldQuiet(t, "corp.test.", "www.corp.test."))
		n := store.Notice{Kind: store.NoticeExpectations, Domain: "corp.test.", Lines: []string{"+ www.corp.test. A 10.53.0.81"}, At: dlvLater}
		if err := s.Notify(n, deliver.NoticeWrites(n, []deliver.Channel{f.ch})); err != nil {
			t.Fatal(err)
		}
		rows := fldDue(t, s, dlvLater)
		notice := rows[len(rows)-1]
		fldPass(t, s, f.ch, windows, fldW, dlvLater)
		want := []string{string(quiet[0].Body), string(notice.Body)}
		if len(before) > 0 {
			want = want[1:]
		} else {
			before["corp.test."] = dlvLater.Add(fldW) // the quiet row opens it
		}
		if got := f.sent(); !slices.Equal(got, want) || !fldSame(windows, before) {
			t.Errorf("with the windows %v: messages %q and windows %v, want %q and %v", before, got, windows, want, before)
		}
	}
}

// A message lists at most 20 rows. A fold of more sends further messages,
// each with the next 20 rows and no head; every message names its part.
func TestFoldOfManyRowsGoesInParts(t *testing.T) {
	for _, n := range []int{21, 22, 41, 42} {
		t.Run(strconv.Itoa(n)+" rows", func(t *testing.T) {
			s, _ := dlvStore(t)
			f := fldNewSlack(t)
			events := []alert.Event{fldQuiet(t, "corp.test.", "head.corp.test.")}
			for i := range n - 1 {
				events = append(events, fldEvent(t, "corp.test.", fmt.Sprintf("h%02d.corp.test.", i), alert.EventOpen, decide.SeverityLow))
			}
			rows := fldAdd(t, s, f.ch, dlvLater, events...)
			attempts := fldPass(t, s, f.ch, map[string]time.Time{}, fldW, dlvLater)
			rest := rows[1:]
			parts := (len(rest) + 19) / 20
			var want []string
			for i := range parts {
				header := "and " + strconv.Itoa(len(rest)) + " more about `corp.test.`"
				if parts > 1 {
					header += fmt.Sprintf(", part %d of %d", i+1, parts)
				}
				var head *store.Row
				if i == 0 {
					head = &rows[0]
				}
				want = append(want, fldFold(t, head, header, rest[i*20:min(i*20+20, len(rest))]...))
			}
			var got []string
			for _, b := range f.sent() {
				got = append(got, fldText(t, b))
				if len(b) >= 8000 {
					t.Errorf("a message of %d octets, want under 8000", len(b))
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("the messages:\n%s\nwant:\n%s", strings.Join(got, "\n----\n"), strings.Join(want, "\n----\n"))
			}
			if ids, _ := fldIDs(attempts); !slices.Equal(ids, fldRowIDs(rows...)) {
				t.Errorf("attempts of the rows %v, want each row once, in the order of the messages", ids)
			}
		})
	}
}

// A refused message gives up each of its rows, and each gets a given-up
// event of its own alert. It opens no window.
func TestFoldRefusedGivesUpEveryRow(t *testing.T) {
	dir := dlvPrivateDir(t)
	s, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	f := fldNewSlack(t, http.StatusBadRequest)
	rows := fldAdd(t, s, f.ch, dlvLater, fldQuiet(t, "corp.test.", "a.corp.test."), fldQuiet(t, "corp.test.", "b.corp.test."),
		fldEvent(t, "corp.test.", "c.corp.test.", alert.EventResolve, decide.SeverityLow))
	windows := map[string]time.Time{}
	attempts := fldPass(t, s, f.ch, windows, fldW, dlvLater)
	if _, states := fldIDs(attempts); len(f.sent()) != 1 || !slices.Equal(states, slices.Repeat([]store.RowState{store.RowGivenUp}, 3)) || len(windows) != 0 {
		t.Errorf("%d messages, states %v and windows %v; want one message, all given up and no window", len(f.sent()), states, windows)
	}
	// A Reader must not share its process with an open Store of the folder.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := store.OpenReader(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	events, err := r.Events(0)
	if err != nil {
		t.Fatal(err)
	}
	var given []int64
	for _, e := range events {
		if e.Kind == "given-up" {
			given = append(given, e.Alert.ID)
		}
	}
	slices.Sort(given)
	if want := []int64{rows[0].Alert, rows[1].Alert, rows[2].Alert}; !slices.Equal(given, want) {
		t.Errorf("given-up events of the alerts %v, want one for each of %v", given, want)
	}
}

// A window is open while now < end <= now + W. One whose end lies further
// ahead was set before the clock stepped back, and counts as closed.
func TestFoldWindowFarAheadCountsAsClosed(t *testing.T) {
	for _, c := range []struct {
		end  time.Time
		held bool
	}{
		{dlvLater, false},
		{dlvLater.Add(time.Nanosecond), true},
		{dlvLater.Add(fldW), true},
		{dlvLater.Add(fldW + time.Nanosecond), false},
	} {
		s, _ := dlvStore(t)
		f := fldNewSlack(t)
		fldAdd(t, s, f.ch, dlvLater, fldQuiet(t, "corp.test.", "www.corp.test."))
		windows := map[string]time.Time{"corp.test.": c.end}
		fldPass(t, s, f.ch, windows, fldW, dlvLater)
		want := dlvLater.Add(fldW)
		if c.held {
			want = c.end
		}
		if held := len(f.sent()) == 0; held != c.held || !windows["corp.test."].Equal(want) {
			t.Errorf("a window to now + %v: held %t and the window now ends at %v; want held %t and %v",
				c.end.Sub(dlvLater), held, windows["corp.test."], c.held, want)
		}
	}
}

// With a window of 0 every row goes alone, as its stored body, as a pass
// sends it, and no window opens.
func TestFoldWindowZeroNeverFolds(t *testing.T) {
	s, _ := dlvStore(t)
	f := fldNewSlack(t)
	rows := fldAdd(t, s, f.ch, dlvLater, fldQuiet(t, "corp.test.", "www.corp.test."), fldQuiet(t, "corp.test.", "mail.corp.test."),
		fldEvent(t, "corp.test.", "ftp.corp.test.", alert.EventResolve, decide.SeverityLow))
	windows := map[string]time.Time{"corp.test.": dlvLater.Add(30 * time.Second)}
	attempts := fldPass(t, s, f.ch, windows, 0, dlvLater)
	var want []string
	for _, r := range rows {
		want = append(want, string(r.Body))
	}
	if got := f.sent(); !slices.Equal(got, want) || len(attempts) != 3 || !windows["corp.test."].Equal(dlvLater.Add(30*time.Second)) || len(windows) != 1 {
		t.Errorf("messages %q, %d attempts and windows %v; want each row alone and the windows as they were", got, len(attempts), windows)
	}
}

// A head whose body is not the plain body of a Slack text cannot carry a
// list, so each row of its group goes alone, as its stored body.
func TestFoldOfABodyThatIsNotSlackTextSendsEachAlone(t *testing.T) {
	s, _ := dlvStore(t)
	c := &dlvFake{name: "slack", min: decide.SeverityLow, answers: map[string]deliver.Outcome{}}
	rows := fldAdd(t, s, c, dlvLater, fldQuiet(t, "corp.test.", "www.corp.test."), fldQuiet(t, "corp.test.", "mail.corp.test."))
	var want []string
	for _, r := range rows {
		c.answers[string(r.Body)] = deliver.Outcome{Status: 200}
		want = append(want, string(r.Body))
	}
	windows := map[string]time.Time{}
	attempts := fldPass(t, s, c, windows, fldW, dlvLater)
	if _, states := fldIDs(attempts); !slices.Equal(c.sent, want) || !slices.Equal(states, []store.RowState{store.RowSent, store.RowSent}) {
		t.Errorf("sent %q with states %v, want each body alone, sent", c.sent, states)
	}
}

// A send that the end of the context cuts is no attempt: the rows of the
// fold keep their attempts and their next try, and no window opens.
func TestFoldStopsWhenContextEnds(t *testing.T) {
	s, _ := dlvStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &dlvCut{dlvFake: dlvFake{name: "slack", min: decide.SeverityLow}, cancel: cancel}
	fldAdd(t, s, c, dlvLater, fldQuiet(t, "corp.test.", "www.corp.test."), fldQuiet(t, "corp.test.", "mail.corp.test."))
	windows := map[string]time.Time{}
	attempts, err := deliver.FoldPass(ctx, s, c, windows, fldW, dlvLater)
	if !errors.Is(err, context.Canceled) || len(attempts) != 0 || len(c.sent) != 1 || len(windows) != 0 {
		t.Errorf("%d attempts, error %v, %d sends, windows %v; want none, context.Canceled, 1 and none", len(attempts), err, len(c.sent), windows)
	}
	for _, r := range fldDue(t, s, dlvLater) {
		if r.Attempts != 0 || !r.NextAt.Equal(dlvLater) {
			t.Errorf("row %d has %d attempts and the next try %v, want 0 and %v", r.ID, r.Attempts, r.NextAt, dlvLater)
		}
	}
}

// ---- The property ----

// fldFake is a Slack channel of the property: its bodies are those of Slack,
// it keeps the event of each body it made, and it answers each send with an
// outcome drawn at random.
type fldFake struct {
	rng  *rand.Rand
	made map[string]alert.Event // by the body of its row
	sent []fldSent
}

type fldSent struct {
	body string
	o    deliver.Outcome
}

var fldOutcomes = []deliver.Outcome{
	{Status: 200}, {Status: 200}, {Status: 200}, {Status: 200}, {Status: 204}, {Status: 200},
	{Status: 500}, {Status: 429, RetryAfter: 3 * time.Second}, {Err: "network: connection refused"},
	{Status: 400, Body: []byte("invalid_payload")},
}

func (f *fldFake) Name() string                 { return "slack" }
func (f *fldFake) MinSeverity() decide.Severity { return decide.SeverityLow }
func (f *fldFake) Message(e alert.Event) []byte {
	b := deliver.SlackMessage(e)
	f.made[string(b)] = e
	return b
}
func (f *fldFake) Notice(n store.Notice) []byte {
	return []byte(`{"text":"notice ` + strings.Join(n.Lines, " ") + `"}`)
}
func (f *fldFake) Send(_ context.Context, body []byte) deliver.Outcome {
	o := fldOutcomes[f.rng.IntN(len(fldOutcomes))]
	f.sent = append(f.sent, fldSent{string(body), o})
	return o
}

// fldHeader is the first line of the list of a fold.
var fldHeader = regexp.MustCompile("^and (\\d+) more about `([^`]*)`(?:, part (\\d+) of (\\d+))?:$")

// fldRank orders the rows of a fold: medium, then low, then a resolve.
func fldRank(e alert.Event) int {
	if e.Kind == alert.EventResolve {
		return 0
	}
	return int(e.Alert.Severity)
}

func fldLoud(e alert.Event) bool {
	return e.Kind != alert.EventResolve && e.Alert.Severity >= decide.SeverityHigh
}

// Random streams of events of every kind and severity, and of notices, on a
// few domains, go through passes at random times, with random answers of
// Slack. Every row reaches Slack in exactly one accepted message, as a
// message of its own, a head or a list line, or it is given up or still
// pending at the end. A loud row or a notice goes alone, as its stored body,
// in the pass in which it is due; a retry goes in that pass too. A quiet row
// of a first try waits at most the window and one pass. The head of a fold
// is its most severe row, and its list names exactly the other rows it
// carries.
func TestFoldProperty(t *testing.T) {
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	rng := rand.New(rand.NewPCG(seed, 11))
	const w, maxStep = 10 * time.Second, 3 * time.Second
	kinds := []alert.EventKind{alert.EventOpen, alert.EventUpdate, alert.EventEscalate, alert.EventReminder, alert.EventResolve}
	for c := range 25 {
		fail := func(format string, args ...any) {
			t.Helper()
			t.Fatalf("seed %d, case %d: %s", seed, c, fmt.Sprintf(format, args...))
		}
		s, _ := dlvStore(t)
		f := &fldFake{rng: rng, made: map[string]alert.Event{}}
		domains := []string{"corp.test.", "shop.test.", "x.test.", "y.test.", "z.test."}[:2+rng.IntN(4)]
		windows := map[string]time.Time{}
		made := 0
		firstDue := map[int64]time.Time{} // of a quiet row of a first try
		accepted := map[int64]int{}       // messages that carried the row and were accepted
		last := map[int64]store.RowState{}
		now := dlvLater
		for pass := range 80 {
			for range rng.IntN(4) {
				at := now.Add(-time.Duration(rng.Int64N(int64(time.Second))))
				if rng.IntN(8) == 0 {
					n := store.Notice{Kind: store.NoticeTest, Lines: []string{fmt.Sprintf("n%d-%d", pass, made)}, At: at}
					if err := s.Notify(n, deliver.NoticeWrites(n, []deliver.Channel{f})); err != nil {
						fail("Notify: %v", err)
					}
				} else {
					d := domains[rng.IntN(len(domains))]
					e := fldEvent(t, d, fmt.Sprintf("h%d.%s", made, d), kinds[rng.IntN(len(kinds))], decide.Severity(1+rng.IntN(4)))
					if err := s.Apply(e.Alert.Check, false, at, deliver.Writes([]alert.Event{e}, []deliver.Channel{f})); err != nil {
						fail("Apply: %v", err)
					}
				}
				made++
			}
			due := fldDue(t, s, now)
			before := len(f.sent)
			attempts, err := deliver.FoldPass(context.Background(), s, f, windows, w, now)
			if err != nil {
				fail("FoldPass: %v", err)
			}
			tried := map[int64]bool{}
			k := 0
			for _, m := range f.sent[before:] {
				carried := fldCarried(t, f, m, attempts[k:], fail)
				for _, a := range carried {
					if a.Outcome.Status != m.o.Status || a.Outcome.Err != m.o.Err {
						fail("row %d was recorded with %+v, the message got %+v", a.Row.ID, a.Outcome, m.o)
					}
					if tried[a.Row.ID] {
						fail("row %d went twice in one pass", a.Row.ID)
					}
					tried[a.Row.ID], last[a.Row.ID] = true, a.Done.State
					if a.Done.State == store.RowSent {
						accepted[a.Row.ID]++
					}
				}
				k += len(carried)
			}
			if k != len(attempts) {
				fail("%d attempts, but the messages carried %d rows", len(attempts), k)
			}
			for _, r := range due {
				e, event := f.made[string(r.Body)]
				switch {
				case !event || fldLoud(e) || r.Attempts >= 1:
					if !tried[r.ID] {
						fail("row %d, loud, a notice or a retry, was due at %v and not sent in that pass", r.ID, now)
					}
				case !tried[r.ID]:
					if _, ok := firstDue[r.ID]; !ok {
						firstDue[r.ID] = now
					}
				default:
					if at, ok := firstDue[r.ID]; ok && now.Sub(at) > w+maxStep {
						fail("quiet row %d was due at %v and first sent at %v, after more than %v", r.ID, at, now, w+maxStep)
					}
					delete(firstDue, r.ID)
				}
			}
			for id, at := range firstDue {
				if now.Sub(at) > w+maxStep {
					fail("quiet row %d was due at %v and is not sent at %v", id, at, now)
				}
			}
			now = now.Add(200*time.Millisecond + time.Duration(rng.Int64N(int64(maxStep-200*time.Millisecond))))
		}
		pending := map[int64]bool{}
		for _, r := range fldDue(t, s, now.Add(2*time.Hour)) {
			pending[r.ID] = true
		}
		seen := len(last)
		for id := range pending {
			if _, ok := last[id]; !ok {
				seen++
			}
		}
		if seen != made {
			fail("%d rows were made, but %d were tried or are pending", made, seen)
		}
		for id, state := range last {
			want := map[store.RowState]int{store.RowSent: 1, store.RowGivenUp: 0, store.RowPending: 0}[state]
			if accepted[id] != want || pending[id] != (state == store.RowPending) {
				fail("row %d ended %v after %d accepted messages, pending %t", id, state, accepted[id], pending[id])
			}
		}
	}
}

// fldCarried reads one message that Slack got and gives the attempts of the
// rows that it carried, from the start of attempts. It fails when the
// message is not one row as stored, or a fold whose head is its most severe
// row and whose list names exactly its other rows.
func fldCarried(t *testing.T, f *fldFake, m fldSent, attempts []deliver.Attempt, fail func(string, ...any)) []deliver.Attempt {
	t.Helper()
	if len(attempts) == 0 {
		fail("a message %q with no attempt", m.body)
	}
	text := fldText(t, m.body)
	at := strings.LastIndex(text, "\n\nand ")
	if !strings.HasPrefix(text, "and ") && at < 0 {
		if string(attempts[0].Row.Body) != m.body {
			fail("the message %q, want the stored body %q of row %d", m.body, attempts[0].Row.Body, attempts[0].Row.ID)
		}
		return attempts[:1]
	}
	head, list := "", text
	if at >= 0 {
		head, list = text[:at], text[at+2:]
	}
	lines := strings.Split(list, "\n")
	h := fldHeader.FindStringSubmatch(lines[0])
	if h == nil || len(lines) < 6 || lines[1] != "" || lines[2] != "```" || lines[len(lines)-3] != "```" || lines[len(lines)-1] != fldShow {
		fail("the message %q is no fold", text)
	}
	listed := lines[3 : len(lines)-3]
	n := len(listed)
	if head != "" {
		n++
	}
	if len(attempts) < n {
		fail("the fold %q carries %d rows, but %d attempts are left", text, n, len(attempts))
	}
	carried := attempts[:n]
	for _, a := range carried {
		e, ok := f.made[string(a.Row.Body)]
		if !ok || fldLoud(e) {
			fail("row %d, loud or a notice, is in the fold %q", a.Row.ID, text)
		}
		if h[2] != e.Alert.Check.Domain.Lower().String() {
			fail("the fold of %s carries row %d of %s", h[2], a.Row.ID, e.Alert.Check.Domain)
		}
	}
	rows := carried
	if head != "" {
		e := f.made[string(carried[0].Row.Body)]
		if fldText(t, string(carried[0].Row.Body)) != head {
			fail("the head %q, want the text of row %d", head, carried[0].Row.ID)
		}
		for _, a := range carried[1:] {
			if fldRank(f.made[string(a.Row.Body)]) > fldRank(e) {
				fail("the head of %q is less severe than row %d", text, a.Row.ID)
			}
		}
		rows = carried[1:]
	}
	for i, a := range rows {
		e := f.made[string(a.Row.Body)]
		if want := "alert " + strconv.FormatInt(e.Alert.ID, 10) + " " + deliver.Clean(e.Label(), 120); listed[i] != want {
			fail("list line %d of %q is %q, want %q", i, text, listed[i], want)
		}
	}
	return carried
}
