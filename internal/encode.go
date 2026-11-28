package internal

import (
	"net/url"
	"sort"
	"strings"
)

// EncodeQuery is a copy-paste of url.Values.Encode, except it uses %20 instead
// of + to encode spaces. This is necessary to correctly render spaces in some
// authenticator apps, like Google Authenticator.
//
// It must still query-escape. url.PathEscape, used here before, leaves '&',
// '+' and '=' alone, so a value such as an issuer of "Acme&secret=..." added
// parameters to the otpauth URL, and Key.Secret() returned the injected
// secret instead of the generated one.
func EncodeQuery(v url.Values) string {
	if v == nil {
		return ""
	}
	var buf strings.Builder
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		vs := v[k]
		keyEscaped := queryEscape(k)
		for _, v := range vs {
			if buf.Len() > 0 {
				buf.WriteByte('&')
			}
			buf.WriteString(keyEscaped)
			buf.WriteByte('=')
			buf.WriteString(queryEscape(v))
		}
	}
	return buf.String()
}

// queryEscape is url.QueryEscape with spaces as %20. QueryEscape writes a
// literal '+' as %2B, so every '+' left in its output is a space.
func queryEscape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}
