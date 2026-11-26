package main

import "testing"

// A second certificate for the name of an open alert is told once, by an
// update that names it, and the service tells it no more after a restart,
// which reads every certificate again.
func TestCrtSecondCertificateIsToldOnceAcrossARestart(t *testing.T) {
	const (
		hash   = "04d54ae0d1b89c0477a054e9bf5823ec3fc4876884edd1700137bcc4b0d9da2a"
		update = "alert update high issuer certificates corp.test."
		link   = "https://crt.sh/?sha256=" + hash
	)
	c := crtNew(t, crtFile, "")
	// The source gives an issuance the same way each time: crtEvil takes
	// its start from the clock.
	one := crtEvil(1)
	c.src.set(one)
	first := runStart(t, c.args...)
	_, i := crtWaitLine(t, first, 0, crtIssuerOpen)
	crtWaitSlack(t, crtOpenWords, 1)

	second := crtEvil(2)
	second["cert_sha256"] = hash
	c.src.set(one, second)
	crtWaitLine(t, first, i+1, update)
	crtWaitSlack(t, link, 1)
	first.stop(t)

	again := runStart(t, c.args...)
	_, j := crtWaitRun(t, again, 0, "ok 2 valid")
	crtWaitRun(t, again, j+1, "ok 2 valid")
	lines := again.stop(t)
	if got := crtAlerts(lines); len(got) > 0 {
		t.Errorf("the restart printed alerts %q for certificates that were told, want none", got)
	}
	if n := crtSlackDistinct(link); n != 1 {
		t.Errorf("Slack got %d different messages that name the second certificate, want 1", n)
	}
	if n := crtSlackDistinct(crtOpenWords); n != 2 {
		t.Errorf("Slack got %d different messages of the issuer alert, want the open and the update", n)
	}
}
