package internal

import (
	"net/url"
	"testing"
)

// Query values must survive a parse: url.PathEscape leaves '&', '+' and '='
// alone, so "AT&T" split into two parameters, "C++" decoded as "C  ", and a
// value containing "&secret=" added a parameter of its own.
func TestEncodeQueryRoundTrips(t *testing.T) {
	for _, s := range []string{
		"AT&T",
		"C++",
		"a=b",
		"Acme&secret=AAAAAAAAAAAAAAAA",
		"Example Co",
		"100% sure; ok?#frag",
		"ünïcødé",
	} {
		in := url.Values{"issuer": {s}, "secret": {"REAL"}}
		got, err := url.ParseQuery(EncodeQuery(in))
		if err != nil {
			t.Fatalf("%q: encoded query does not parse: %v", s, err)
		}
		if len(got) != 2 || got.Get("issuer") != s || len(got["secret"]) != 1 || got.Get("secret") != "REAL" {
			t.Errorf("%q: round-tripped to %v", s, got)
		}
	}
}

// Spaces stay %20, not '+': Google Authenticator shows a '+' literally.
func TestEncodeQuerySpacesArePercentEncoded(t *testing.T) {
	if got := EncodeQuery(url.Values{"issuer": {"Example Co"}}); got != "issuer=Example%20Co" {
		t.Errorf("got %q, want issuer=Example%%20Co", got)
	}
}
