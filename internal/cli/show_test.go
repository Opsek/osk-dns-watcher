package cli

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Opsek/osk-dns-watcher/internal/alert"
	"github.com/Opsek/osk-dns-watcher/internal/decide"
	"github.com/Opsek/osk-dns-watcher/internal/deliver"
	"github.com/Opsek/osk-dns-watcher/internal/dnswire"
	"github.com/Opsek/osk-dns-watcher/internal/store"
)

// shwWorld stores an open alert, a resolved alert, and a resolved alert that
// the store then prunes, and gives the three ids.
func shwWorld(t *testing.T) (w *cliWorld, open, closed, pruned alert.Alert) {
	t.Helper()
	w = cliNewWorld(t, false)
	rec := func(name string) alert.Alert {
		return cliAlert(decide.RuleRecordSet, decide.SeverityHigh, cliRecordsKey("corp.test.", name, dnswire.TypeA), "10.53.0.81", cliT0, "10.53.0.99")
	}
	cliStore(t, w.state, func(s *store.Store) {
		pruned = cliOpen(t, s, cliT0, rec("old.corp.test."))[0]
		pruned.Open, pruned.Resolved = false, cliT0.Add(time.Minute)
		cliApply(t, s, cliT0, cliEvent(alert.EventResolve, pruned, pruned.Severity, pruned.Resolved))
		closed = cliOpen(t, s, cliT0, rec("ftp.corp.test."))[0]
		closed.Open, closed.Resolved = false, cliT0.Add(90*time.Minute)
		cliApply(t, s, cliT0, cliEvent(alert.EventResolve, closed, closed.Severity, closed.Resolved))
		low := cliAlert(decide.RuleNotCovered, decide.SeverityLow, cliRecordsKey("corp.test.", "mail.corp.test.", dnswire.TypeA), "", cliT0, "10.53.0.82")
		low.Severity, low.Peak = decide.SeverityMedium, decide.SeverityHigh
		open = cliOpen(t, s, cliT0, low)[0]
		if n, _, err := s.Prune(cliT0.Add(5*time.Minute), 10); err != nil || n != 1 {
			t.Fatalf("Prune: %d alerts, %v; want 1", n, err)
		}
	})
	return w, open, closed, pruned
}

func shwRun(w *cliWorld, args ...string) (int, string, string) {
	return cliRun(5*time.Second, "show", append([]string{"--config", w.config}, args...)...)
}

// An open alert shows as its open message, with the number line, as Slack
// would get it now.
func TestShowPrintsTheSlackTextOfAnOpenAlert(t *testing.T) {
	w, open, _, _ := shwWorld(t)
	n := strconv.FormatInt(open.ID, 10)
	code, out, errOut := shwRun(w, n)
	want := deliver.SlackText(alert.Event{Kind: alert.EventOpen, Alert: open, Was: open.Severity, At: open.Opened}) + "\n"
	if code != 0 || errOut != "" || out != want {
		t.Fatalf("osk-dns-watcher show %s: exit code %d, errors %q, output:\n%s\nwant 0, none and:\n%s", n, code, errOut, out, want)
	}
	if head := ":large_orange_circle: *MEDIUM*"; !strings.HasPrefix(out, head) {
		t.Errorf("the text starts %q, want the severity of now, %q", strings.SplitN(out, "\n", 2)[0], head)
	}
	if tail := "\n\nalert " + n + " · to accept: `./osk-dns-watcher accept " + n + "`\n"; !strings.HasSuffix(out, tail) {
		t.Errorf("the text does not end with its number line %q:\n%s", tail, out)
	}
}

// A closed alert shows as its resolve, which names how long it was open.
func TestShowPrintsTheResolveOfAClosedAlert(t *testing.T) {
	w, _, closed, _ := shwWorld(t)
	n := strconv.FormatInt(closed.ID, 10)
	code, out, errOut := shwRun(w, n)
	want := deliver.SlackText(alert.Event{Kind: alert.EventResolve, Alert: closed, Was: closed.Severity, At: closed.Resolved}) + "\n"
	if code != 0 || errOut != "" || out != want {
		t.Fatalf("osk-dns-watcher show %s: exit code %d, errors %q, output:\n%s\nwant 0, none and:\n%s", n, code, errOut, out, want)
	}
	for _, part := range []string{":white_check_mark: *RESOLVED*", ":clock3: Open for 1 h 30 min", "\n\nalert " + n + "\n"} {
		if !strings.Contains(out, part) {
			t.Errorf("the text lacks %q:\n%s", part, out)
		}
	}
}

// With --json the command prints the webhook body of the same event, on one
// line.
func TestShowJSONPrintsTheWebhookBody(t *testing.T) {
	w, open, closed, _ := shwWorld(t)
	for _, c := range []struct {
		a    alert.Alert
		kind alert.EventKind
		at   time.Time
	}{{open, alert.EventOpen, open.Opened}, {closed, alert.EventResolve, closed.Resolved}} {
		n := strconv.FormatInt(c.a.ID, 10)
		code, out, errOut := shwRun(w, "--json", n)
		want := string(deliver.WebhookMessage(alert.Event{Kind: c.kind, Alert: c.a, Was: c.a.Severity, At: c.at})) + "\n"
		if code != 0 || errOut != "" || out != want {
			t.Errorf("osk-dns-watcher show --json %s: exit code %d, errors %q, output:\n%s\nwant 0, none and:\n%s", n, code, errOut, out, want)
		}
		var body struct {
			Event string `json:"event"`
			Was   string `json:"was"`
			Alert int64  `json:"alert"`
		}
		if err := json.Unmarshal([]byte(out), &body); err != nil || body.Event != c.kind.String() || body.Was != c.a.Severity.String() || body.Alert != c.a.ID {
			t.Errorf("the body of alert %s gives event %q, was %q and alert %d (%v); want %q, %q and %d",
				n, body.Event, body.Was, body.Alert, err, c.kind, c.a.Severity, c.a.ID)
		}
	}
}

// A number that the store no longer holds, or never held, exits 1 and says
// so; the store's own words stay out.
func TestShowOfANumberThatTheStoreDoesNotHold(t *testing.T) {
	w, open, _, pruned := shwWorld(t)
	for _, id := range []int64{pruned.ID, open.ID + 1} {
		n := strconv.FormatInt(id, 10)
		code, out, errOut := shwRun(w, n)
		if want := "osk-dns-watcher: no alert " + n + "\n"; code != 1 || out != "" || errOut != want {
			t.Errorf("osk-dns-watcher show %s: exit code %d, output %q, errors %q; want 1, nothing and %q", n, code, out, errOut, want)
		}
	}
}

// An alert id counts from 1, as for accept.
func TestShowRefusesAnIdBelow1(t *testing.T) {
	w, _, _, _ := shwWorld(t)
	for _, id := range []string{"0", "-3"} {
		code, out, errOut := shwRun(w, "--", id)
		first, _, _ := strings.Cut(errOut, "\n")
		if want := `osk-dns-watcher show: "` + id + `" is not an alert id`; code != 2 || out != "" || first != want {
			t.Errorf("osk-dns-watcher show %s: exit code %d, output %q, first error line %q; want 2, nothing and %q", id, code, out, first, want)
		}
	}
}

// show closes its reader before it prints.
func TestShowLeavesNoDatabaseFileOpen(t *testing.T) {
	w, open, _, _ := shwWorld(t)
	if cleOpenFiles(t, w.state) < 0 {
		t.Skip("the process lists no open files")
	}
	if code, _, errOut := shwRun(w, strconv.FormatInt(open.ID, 10)); code != 0 {
		t.Fatalf("osk-dns-watcher show: exit code %d: %s", code, errOut)
	}
	if n := cleOpenFiles(t, w.state); n != 0 {
		t.Errorf("osk-dns-watcher show left %d database files open, want 0", n)
	}
}
