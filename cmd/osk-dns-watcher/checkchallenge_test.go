package main

import (
	"slices"
	"testing"
)

// check --expect asks for the CNAME of a delegated challenge like any other line.
func TestExpectKeysAskTheCNAMEOfAChallengeName(t *testing.T) {
	f := dngqParse(t, "_acme-challenge.corp.test. CNAME validate.dnshost.test.")
	got := dngqKeys(expectKeys(f))
	if want := "records corp.test. _acme-challenge.corp.test. CNAME"; !slices.Contains(got, want) {
		t.Errorf("expectKeys gave %q; want it to hold %q", got, want)
	}
}
