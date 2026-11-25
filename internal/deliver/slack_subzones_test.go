package deliver_test

import (
	"strings"
	"testing"

	"github.com/Opsek/osk-dns-watcher/internal/alert"
	"github.com/Opsek/osk-dns-watcher/internal/deliver"
)

// Long subzone names fill the headline and the action twice over. The text
// must still fit, and the view must still show what the servers said: it is
// the proof that the host does not exist.
func TestSlackTextOfManyLongSubzonesKeepsTheProof(t *testing.T) {
	r := dngRules()[2]
	var lines []string
	for _, c := range "abcdefgh" {
		owner := string(c) + strings.Repeat("a", 62) + "." + strings.Repeat("b", 30) + ".corp.test."
		lines = append(lines, owner+" NS ns3.dnshost.test.")
	}
	r.expected = strings.Join(lines, "; ")
	e := dngEvent(t, alert.EventOpen, r)
	// The host and six subzones in the headline; the action does not repeat them.
	if fault := dngFault(e, 1+6); fault != "" {
		t.Errorf("the message is faulty: %s", fault)
	}
	text := deliver.SlackText(e)
	for _, want := range []string{"\nnow        no such name\n", "\nseen at    ns1.dnshost.test. (10.53.0.11)   TTL 300\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("the view lost the line %q:\n%s", strings.TrimSpace(want), text)
		}
	}
}

// With no pointing line to read, the alert keeps the words of the domain.
func TestSlackTextOfTheNameServerHostAlertWithNoPointingLine(t *testing.T) {
	r := dngRules()[2]
	r.expected = ""
	got := strings.Split(deliver.SlackText(dngEvent(t, alert.EventOpen, r)), "\n")[0]
	if want := ":rotating_light: *CRITICAL*" + dlvDot + r.headline; got != want {
		t.Errorf("headline %q, want %q", got, want)
	}
}
