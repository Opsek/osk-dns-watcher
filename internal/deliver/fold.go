package deliver

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/Opsek/osk-dns-watcher/internal/decide"
	"github.com/Opsek/osk-dns-watcher/internal/store"
)

// FoldPass is the pass of the Slack channel c. It sends each loud row and
// each notice alone, with its stored body, in its place by id, as a pass
// does. The quiet rows of one domain form one group, in the place of its
// lowest id, which goes as one message, or as a few when it holds many rows.
//
// After a message of a domain, the domain has a window of w. A group of a
// domain with an open window waits in the store for the end of the window,
// unless it holds a retry. So a quiet row waits at most w, and a domain gets
// at most one quiet message in each w, retries apart. windows holds the end
// of the window of each domain from pass to pass; w 0 sends every row alone.
func FoldPass(ctx context.Context, s *store.Store, c Channel, windows map[string]time.Time, w time.Duration, now time.Time) ([]Attempt, error) {
	if w <= 0 {
		return passChannel(ctx, s, c, now)
	}
	// The windows are compared with the times of the store, which are those
	// of the wall clock.
	now = now.Round(0)
	rows, err := s.Due(c.Name(), now)
	if err != nil {
		return nil, err
	}
	var made []Attempt
	for _, u := range units(rows) {
		if ctx.Err() != nil {
			return made, ctx.Err()
		}
		var tried []Attempt
		if quiet(u[0]) {
			tried, err = sendGroup(ctx, s, c, windows, w, u, now)
		} else {
			tried, err = sendMessage(ctx, s, c, u[0].Body, u, now)
		}
		made = append(made, tried...)
		if err != nil {
			return made, err
		}
	}
	return made, nil
}

// quiet tells a row that may wait and fold: an event of severity low or
// medium, and every resolve. Every other row, a high or critical event or a
// notice, goes at once and alone.
func quiet(r store.Row) bool {
	if r.Alert == 0 {
		return false
	}
	return r.Kind == "resolve" || r.Severity == decide.SeverityLow || r.Severity == decide.SeverityMedium
}

// units splits the due rows, in id order, into what goes together: each
// loud row alone, and the quiet rows of each domain as one group in the
// place of the first of them.
func units(rows []store.Row) [][]store.Row {
	var out [][]store.Row
	group := map[string]int{}
	for _, r := range rows {
		if !quiet(r) {
			out = append(out, []store.Row{r})
			continue
		}
		i, ok := group[r.Domain]
		if !ok {
			i = len(out)
			group[r.Domain] = i
			out = append(out, nil)
		}
		out[i] = append(out[i], r)
	}
	return out
}

// sendGroup holds the quiet rows g of one domain until the end of its open
// window, or sends them now and opens a window when the domain has none.
// The second bound of an open window closes it after the clock stepped back.
func sendGroup(ctx context.Context, s *store.Store, c Channel, windows map[string]time.Time, w time.Duration, g []store.Row, now time.Time) ([]Attempt, error) {
	domain := g[0].Domain
	end, ok := windows[domain]
	open := ok && now.Before(end) && !end.After(now.Add(w))
	retry := slices.ContainsFunc(g, func(r store.Row) bool { return r.Attempts >= 1 })
	if open && !retry {
		ids := make([]int64, len(g))
		for i, r := range g {
			ids[i] = r.ID
		}
		return nil, s.Hold(ids, end)
	}
	var made []Attempt
	for _, m := range messages(g) {
		if ctx.Err() != nil {
			return made, ctx.Err()
		}
		tried, err := sendMessage(ctx, s, c, m.body, m.rows, now)
		made = append(made, tried...)
		if err != nil {
			return made, err
		}
		if !open && tried[0].Done.State == store.RowSent {
			windows[domain], open = now.Add(w), true
		}
	}
	return made, nil
}

// message is one body and the rows that it carries, the head first.
type message struct {
	body []byte
	rows []store.Row
}

// messages gives the messages of a group. One row goes as its stored body.
// More rows go as the stored text of the head, the first by foldOrder, with
// the others listed after it, at most maxListed in each message.
func messages(g []store.Row) []message {
	ranked := slices.SortedFunc(slices.Values(g), foldOrder)
	head, rest := ranked[0], ranked[1:]
	text, ok := slackText(head.Body)
	if len(g) == 1 || !ok {
		var alone []message
		for _, r := range g {
			alone = append(alone, message{r.Body, []store.Row{r}})
		}
		return alone
	}
	parts := (len(rest) + maxListed - 1) / maxListed
	var out []message
	for i := range parts {
		listed := rest[i*maxListed : min((i+1)*maxListed, len(rest))]
		part := foldPart(head.Domain, len(rest), i+1, parts, listed)
		if i == 0 {
			out = append(out, message{slackBody(text + "\n\n" + part), append([]store.Row{head}, listed...)})
			continue
		}
		out = append(out, message{slackBody(part), listed})
	}
	return out
}

// foldOrder puts medium rows first, then low rows, then resolves, each in
// id order.
func foldOrder(a, b store.Row) int {
	return cmp.Or(cmp.Compare(rank(b), rank(a)), cmp.Compare(a.ID, b.ID))
}

func rank(r store.Row) int {
	if r.Kind == "resolve" {
		return 0
	}
	return int(r.Severity)
}
