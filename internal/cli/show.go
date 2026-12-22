package cli

import (
	"encoding/json"
	"errors"
	"io"
	"strconv"

	"github.com/Opsek/osk-dns-watcher/internal/alert"
	"github.com/Opsek/osk-dns-watcher/internal/deliver"
	"github.com/Opsek/osk-dns-watcher/internal/store"
)

// Show runs "osk-dns-watcher show": it prints the Slack text of one alert as
// it is now, with --json the webhook body of the same event. A Slack message
// that folds several alerts names the others by number only.
func Show(args []string, stdout, stderr io.Writer) int {
	o, msg := showCommand.parse(args, false)
	if msg != "" {
		return showCommand.wrongUse(stderr, msg)
	}
	id, msg := alertID(o.args)
	if msg != "" {
		return showCommand.wrongUse(stderr, msg)
	}
	_, r, code := open(o.config, stderr)
	if code != 0 {
		return code
	}
	a, err := r.Alert(id)
	closeReader(r)
	if errors.Is(err, store.ErrNoAlert) {
		return fail(stderr, 1, "osk-dns-watcher: no alert "+strconv.FormatInt(id, 10)+"\n")
	}
	if err != nil {
		return failErr(stderr, err)
	}
	// The event that the alert's state tells: open while it is open, else
	// its resolve.
	e := alert.Event{Kind: alert.EventOpen, Alert: a, Was: a.Severity, At: a.Opened}
	if !a.Open {
		e.Kind, e.At = alert.EventResolve, a.Resolved
	}
	p := &printer{w: stdout, json: o.json}
	p.print(deliver.SlackText(e), json.RawMessage(deliver.WebhookMessage(e)))
	return p.done(stderr, 0)
}
