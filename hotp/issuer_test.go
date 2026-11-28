package hotp

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// An issuer is often a tenant or organization name, so it can be chosen by
// someone other than the integrator. It must not be able to add parameters
// to the enrollment URL: Key.Secret() reads the secret back from that URL,
// and an injected "&secret=" used to shadow the generated one.
func TestGenerateIssuerCannotInjectQueryParameters(t *testing.T) {
	secret := []byte("12345678901234567890")
	want := b32NoPadding.EncodeToString(secret)
	for _, issuer := range []string{"Acme&secret=AAAAAAAAAAAAAAAA", "AT&T", "C++", "Example Co"} {
		k, err := Generate(GenerateOpts{Issuer: issuer, AccountName: "alice@example.com", Secret: secret})
		require.NoError(t, err)
		require.Equal(t, want, k.Secret(), "issuer %q changed the secret: %s", issuer, k.URL())
		require.Equal(t, issuer, k.Issuer(), "issuer %q did not round-trip: %s", issuer, k.URL())
	}
}
