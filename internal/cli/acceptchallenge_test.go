package cli

import (
	"strconv"
	"testing"

	"github.com/Opsek/osk-dns-watcher/internal/decide"
	"github.com/Opsek/osk-dns-watcher/internal/dnswire"
	"github.com/Opsek/osk-dns-watcher/internal/store"
)

// A CNAME line at a challenge name, which init writes for a delegated
// challenge, is an ordinary line for accept: it takes the new target.
func TestAcceptTakesTheCNAMELineOfAChallengeName(t *testing.T) {
	const file = "domain corp.test.\ncorp.test. NS ns1.corp.test. | ns2.corp.test.\n" +
		"_acme-challenge.corp.test. CNAME validate.dnshost.test.\n"
	w := cliNewWorld(t, false)
	cliWriteFile(t, w.corp, file)
	key := cliRecordsKey("corp.test.", "_acme-challenge.corp.test.", dnswire.TypeCNAME)
	var id int64
	cliStore(t, w.state, func(s *store.Store) {
		id = cliOpen(t, s, cliT0, cliAlert(decide.RuleRecordSet, decide.SeverityHigh, key, "validate.dnshost.test.", cliT0, "evil.test."))[0].ID
	})
	old, line := "_acme-challenge.corp.test. CNAME validate.dnshost.test.", "_acme-challenge.corp.test. CNAME evil.test."
	code, out, errOut := cliAccept(w, strconv.FormatInt(id, 10))
	if code != 0 || errOut != "" {
		t.Errorf("accept: exit code %d, errors %q; want 0 and none", code, errOut)
	}
	cliSame(t, "accept", out, w.corp+":3", "- "+old, "+ "+line, cliToWrite(w, id, w.corp, old, line))
	code, _, errOut = cliAccept(w, "--write", cliChangeCode(id, w.corp, old, line), strconv.FormatInt(id, 10))
	if code != 0 || errOut != "" {
		t.Errorf("accept --write: exit code %d, errors %q; want 0 and none", code, errOut)
	}
	if got, want := cliRead(t, w.corp), cliReplaced(file, 3, line); got != want {
		t.Errorf("the file holds %q; want %q", got, want)
	}
}
