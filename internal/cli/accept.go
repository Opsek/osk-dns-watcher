package cli

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/Opsek/osk-dns-watcher/internal/alert"
	"github.com/Opsek/osk-dns-watcher/internal/config"
	"github.com/Opsek/osk-dns-watcher/internal/decide"
	"github.com/Opsek/osk-dns-watcher/internal/deliver"
	"github.com/Opsek/osk-dns-watcher/internal/dnswire"
	"github.com/Opsek/osk-dns-watcher/internal/expect"
	"github.com/Opsek/osk-dns-watcher/internal/observe/obs"
)

// change is one line of an expectations file, before and after.
type change struct {
	Type    string `json:"type"`
	File    string `json:"file"`
	Line    int    `json:"line"`
	Old     string `json:"old"` // "" for an appended line: a line of the file is never empty
	New     string `json:"new"`
	Written bool   `json:"written"`
	Code    string `json:"code"` // the value of --write that writes this change
	data    []byte // the whole file after the change
}

// writeCode is the code of the change ch for alert id: the first 32 hex
// digits of the SHA-256 of the id, the file, the line it removes (none for an
// appended line), "--" and the line it writes, each followed by LF. The
// servers choose the new line, so the code has 128 bits, which no search for
// a line with the code that the operator saw can match; and it covers the
// whole change, not only that line.
func writeCode(id int64, ch change) string {
	parts := []string{strconv.FormatInt(id, 10), ch.File}
	if ch.Old != "" {
		parts = append(parts, ch.Old)
	}
	parts = append(parts, "--", ch.New)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n") + "\n"))
	return hex.EncodeToString(sum[:])[:32]
}

// Accept runs "osk-dns-watcher accept": it prints the change of the expectations file
// that makes what the servers of one open alert show the expected set, and
// writes it only with --write and the code of the change that it printed.
// The servers may show another set by then, and the operator must see each
// line before it becomes trusted.
func Accept(args []string, stdout, stderr io.Writer) int {
	o, msg := acceptCommand.parse(args, true)
	if msg != "" {
		return acceptCommand.wrongUse(stderr, msg)
	}
	id, msg := alertID(o.args)
	if msg != "" {
		return acceptCommand.wrongUse(stderr, msg)
	}
	c, r, code := open(o.config, stderr)
	if code != 0 {
		return code
	}
	a, err := r.Alert(id)
	// Closed before any file is touched, so the service never waits for it.
	closeReader(r)
	if err != nil {
		return failErr(stderr, err)
	}
	ch, err := changeFor(c, a)
	switch {
	case err != nil || o.code == "":
	case o.code != ch.Code:
		err = fmt.Errorf("the alert changed since you looked; run osk-dns-watcher accept %d again", id)
	default:
		err = replaceFile(ch.File, ch.data)
		ch.Written = err == nil
	}
	if err != nil {
		return failErr(stderr, err)
	}
	p := &printer{w: stdout, json: o.json}
	p.print(ch.text(o.config, id), ch)
	return p.done(stderr, 0)
}

func alertID(args []string) (int64, string) {
	if len(args) != 1 {
		return 0, "want one alert id"
	}
	id, err := strconv.ParseInt(args[0], 10, 64)
	if err != nil || id < 1 {
		return 0, strconv.Quote(args[0]) + " is not an alert id"
	}
	return id, ""
}

func changeFor(c *config.Config, a alert.Alert) (change, error) {
	if !a.Open {
		return change{}, fmt.Errorf("alert %d is not open", a.ID)
	}
	if hint := refusal(a.Rule); hint != "" {
		return change{}, fmt.Errorf("accept cannot change the file for %s %s alert: %s", article(a.Rule.String()), a.Rule, hint)
	}
	// The alerts of these rules list many names by design, so the servers
	// cannot disagree about them. A zone alert lists a line for each cut on
	// the path.
	listsNames := a.Rule == decide.RuleCertName || a.Rule == decide.RuleHostnames
	var text string
	if !listsNames && a.Rule != decide.RuleZone {
		var err error
		if text, err = seenText(a); err != nil {
			return change{}, err
		}
	}
	i := slices.IndexFunc(c.Domains, func(d config.Domain) bool { return d.Name.Equal(a.Check.Domain) })
	if i < 0 {
		return change{}, fmt.Errorf("%s is not a domain of the config", a.Check.Domain.Lower())
	}
	path := c.Domains[i].Expect
	data, f, err := readExpect(path)
	if err != nil {
		return change{}, err
	}
	var ch change
	switch {
	case listsNames:
		ch, err = namesChange(path, data, f, a)
	case a.Rule == decide.RuleZone:
		ch, err = cutsChange(path, data, f, a)
	default:
		ch, err = editFile(path, data, f, a, text)
	}
	if err != nil {
		return change{}, err
	}
	ch.Code = writeCode(a.ID, ch)
	return ch, nil
}

// article is "an" before a vowel and "a" before any other letter.
func article(word string) string {
	if strings.ContainsAny(word[:1], "aeiou") {
		return "an"
	}
	return "a"
}

// refusal gives why the file cannot be changed for an alert of rule r, or ""
// when it can. Each message offers the command exactly when it can.
func refusal(r decide.Rule) string {
	if deliver.CanAccept(r) {
		return ""
	}
	return cmp.Or(refusals[r], "edit the file by hand")
}

// refusals are the hints of the rules that accept refuses. A map, not a
// switch that names every rule: CanAccept alone holds the list of the rules
// that accept acts on.
var refusals = map[decide.Rule]string{
	decide.RuleIssuer:         "the CAA lines and the issuer lines of the file decide which authorities may issue; change them by hand, or have the certificate revoked if it is not yours",
	decide.RuleGlue:           "edit the address line of each nameserver host that differs",
	decide.RuleGone:           "nothing to accept: the domain must exist at the parent zone",
	decide.RuleInvalidFile:    "fix the file",
	decide.RuleCheckFailing:   "nothing to accept: no server answers",
	decide.RuleZoneChanged:    "nothing to accept: no check saw a watched record change",
	decide.RuleDisagree:       "nothing to accept: the servers give different sets; find the server that is wrong",
	decide.RuleAliasTarget:    "nothing to accept: the name does not exist; change or remove the line that points at it",
	decide.RuleMailTarget:     "nothing to accept: the name does not exist; change or remove the line that points at it",
	decide.RuleNameServerHost: "nothing to accept: the nameserver does not exist; change the delegation and the NS line",
	decide.RuleChallenge:      "a challenge record changes with each certificate request; remove the line by hand if you use DNS challenges",
	decide.RuleWildcard:       "write the lines of the wildcard by hand",
}

// seenText refuses when the servers show more than one set: accept cannot
// tell which one is right.
func seenText(a alert.Alert) (string, error) {
	var texts []string
	for _, l := range a.Lines {
		if !slices.Contains(texts, l.Text) {
			texts = append(texts, l.Text)
		}
	}
	switch len(texts) {
	case 0:
		return "", errors.New("no server gave a set for this alert; edit the file by hand")
	case 1:
		return texts[0], nil
	}
	return "", fmt.Errorf("the servers disagree: %s; edit the file by hand", strings.Join(texts, "; "))
}

// readExpect reads the file once, so that the bytes it changes are the bytes
// it parsed.
func readExpect(path string) ([]byte, *expect.File, error) {
	data, err := config.ReadRegular(path, config.MaxExpectFile)
	if err != nil {
		return nil, nil, errors.New(config.ReadProblem(path, err).String())
	}
	f, err := expect.Parse(data)
	var e *expect.Error
	if errors.As(err, &e) {
		problems := make([]config.Problem, len(e.Problems))
		for i, p := range e.Problems {
			problems[i] = config.Problem{File: path, Line: p.Line, Text: p.Text}
		}
		return nil, nil, problemsErr(problems)
	}
	return data, f, err
}

// editFile replaces the line of the alert's set, or appends one for a set
// that no line covers; every other octet stays, comments too. The alert's
// check names the set: the key of a delegation, DS or records check holds
// the name and type of the line that covers it.
func editFile(path string, data []byte, f *expect.File, a alert.Alert, text string) (change, error) {
	if a.Check.Kind == obs.KindPolicy {
		return policyChange(path, data, f, a, text)
	}
	name, t := a.Check.Name, a.Check.Type
	set := name.Lower().String() + " " + t.String()
	line := ownerField(name) + " " + t.String() + " " + text
	e, found := f.Find(name, t)
	var ch change
	switch {
	case a.Rule == decide.RuleNotCovered && found:
		return change{}, fmt.Errorf("the file has a line for %s now", set)
	case a.Rule == decide.RuleNotCovered:
		ch = appendLine(path, string(data), line)
	case a.Rule == decide.RuleCAA:
		// The alert names the name that was checked; the line that governs it
		// may be at a name above it, so the file is judged by the climb.
		if err := caaUnchanged(f, name, a.Expected); err != nil {
			return change{}, err
		}
		if found {
			ch = replaceLine(path, string(data), e.Line, line)
		} else {
			ch = appendLine(path, string(data), line)
		}
	case !found:
		return change{}, fmt.Errorf("the file changed since this alert: it has no line for %s", set)
	case e.FormText() != a.Expected:
		return change{}, fmt.Errorf("the file changed since this alert: %s is now %s", set, e.FormText())
	default:
		ch = replaceLine(path, string(data), e.Line, line)
	}
	return ch, parses(ch)
}

// policyChange replaces the mta-sts line with the policy that the fetch read.
// A text that does not read gives a line that does not parse, which parses
// refuses.
func policyChange(path string, data []byte, f *expect.File, a alert.Alert, text string) (change, error) {
	switch {
	case f.Policy == nil:
		return change{}, errors.New("the file has no mta-sts line now")
	case f.Policy.String() != a.Expected:
		return change{}, fmt.Errorf("the file changed since this alert: the mta-sts line is now %s", f.Policy)
	}
	ch := replaceLine(path, string(data), f.Policy.Line, text)
	return ch, parses(ch)
}

// parses refuses a change that would leave a file that does not parse.
func parses(ch change) error {
	if _, err := expect.Parse(ch.data); err != nil {
		return fmt.Errorf("the new line is not valid: %v; edit the file by hand", err)
	}
	return nil
}

// namesChange appends a certname line for each name of the alert that the
// file does not list now, in canonical order.
func namesChange(path string, data []byte, f *expect.File, a alert.Alert) (change, error) {
	var names []dnswire.Name
	for _, l := range a.Lines {
		n, err := dnswire.ParseName(l.Text)
		if err == nil && !listed(f, n, a.Rule) && !slices.ContainsFunc(names, n.Equal) {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return change{}, errors.New("the file lists every name of this alert now")
	}
	slices.SortFunc(names, dnswire.Compare)
	lines := make([]string, len(names))
	for i, n := range names {
		lines[i] = "certname " + n.Lower().String()
	}
	ch := appendLine(path, string(data), strings.Join(lines, "\n"))
	return ch, parses(ch)
}

// cutsChange appends the NS line of each cut that the zone alert shows on
// the path, in the order of the path. A line that holds only a zone name
// says that another zone answered: no line can accept that.
func cutsChange(path string, data []byte, f *expect.File, a alert.Alert) (change, error) {
	var cuts []dnswire.Name
	var lines []string
	for _, l := range a.Lines {
		owner, set, ok := strings.Cut(l.Text, " NS ")
		cut, err := dnswire.ParseName(owner)
		if !ok || err != nil {
			return change{}, errors.New("accept cannot change the file for a zone alert: add or remove the NS pair of the subzone by hand")
		}
		line := ownerField(cut) + " NS " + set
		if i := slices.IndexFunc(cuts, cut.Equal); i >= 0 {
			if lines[i] != line {
				return change{}, fmt.Errorf("the servers disagree: %s; %s; edit the file by hand", lines[i], line)
			}
			continue
		}
		if _, found := f.Find(cut, dnswire.TypeNS); found {
			return change{}, fmt.Errorf("the file has a line for %s NS now", cut.Lower())
		}
		cuts, lines = append(cuts, cut), append(lines, line)
	}
	if len(lines) == 0 {
		return change{}, errors.New("no server gave a set for this alert; edit the file by hand")
	}
	ch := appendLine(path, string(data), strings.Join(lines, "\n"))
	return ch, parses(ch)
}

// listed tells whether the file accounts for n as the rule judges it: a
// certname line lists a name for both rules; for hostnames, the domain and
// the owner of a line list it too.
func listed(f *expect.File, n dnswire.Name, r decide.Rule) bool {
	if slices.ContainsFunc(f.CertNames, n.Equal) {
		return true
	}
	if r != decide.RuleHostnames {
		return false
	}
	return n.Equal(f.Domain) || slices.ContainsFunc(f.Expectations, func(e expect.Expectation) bool { return e.Name.Equal(n) })
}

// caaUnchanged checks that the CAA line that governs name is still the one
// that the alert expected.
func caaUnchanged(f *expect.File, name dnswire.Name, expected string) error {
	_, line, ok := decide.CAAPolicy(f, name)
	if ok && line.FormText() == expected {
		return nil
	}
	now := "none"
	if ok {
		now = line.FormText()
	}
	return fmt.Errorf("the file changed since this alert: the CAA policy for %s is now %s", name.Lower(), now)
}

// ownerField writes a leading # with a backslash, as the file's canonical
// print does: a line that starts with # is a comment.
func ownerField(n dnswire.Name) string {
	s := n.Lower().String()
	if strings.HasPrefix(s, "#") {
		return `\` + s
	}
	return s
}

// replaceLine replaces line n, counted from 1 at each line feed as the
// parser counts.
func replaceLine(path, data string, n int, line string) change {
	lines := strings.SplitAfter(data, "\n")
	old, lf := strings.CutSuffix(lines[n-1], "\n")
	lines[n-1] = line
	if lf {
		lines[n-1] += "\n"
	}
	return change{Type: "change", File: path, Line: n, Old: old, New: line, data: []byte(strings.Join(lines, ""))}
}

func appendLine(path, data, line string) change {
	if data != "" && !strings.HasSuffix(data, "\n") {
		data += "\n"
	}
	n := strings.Count(data, "\n") + 1
	return change{Type: "change", File: path, Line: n, New: line, data: []byte(data + line + "\n")}
}

// text gives the change, then "written", or the command that writes it for
// the config file config and the alert id.
func (ch change) text(config string, id int64) string {
	lines := []string{ch.File + ":" + strconv.Itoa(ch.Line)}
	if ch.Old != "" {
		lines = append(lines, "- "+ch.Old)
	}
	for _, l := range strings.Split(ch.New, "\n") {
		lines = append(lines, "+ "+l)
	}
	if ch.Written {
		return strings.Join(append(lines, "written"), "\n")
	}
	return strings.Join(append(lines, "To write this change: osk-dns-watcher accept --config "+config+" --write "+ch.Code+" "+strconv.FormatInt(id, 10)), "\n")
}

// replaceFile puts data in a new file beside path and renames it over path,
// so that the service reads either the old file or the new one, never a part.
// The new file gets the old one's mode. A symbolic link stays: the file that
// it names is replaced, in its own folder.
func replaceFile(path string, data []byte) error {
	path, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(data)
	// Sync before the rename: a crash must not leave an empty file in place.
	err = errors.Join(err, tmp.Chmod(info.Mode().Perm()), tmp.Sync(), tmp.Close())
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name()) // the old file stands; only the new one is cleared away
	}
	return err
}
