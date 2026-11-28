package hotp

import (
	"encoding/base32"
	"testing"

	"github.com/DragonSecurity/otp"
	"github.com/stretchr/testify/require"
)

// Authenticator apps display codes in groups ("755 224"), and users type
// them that way. Whitespace anywhere is ignored; anything else still has to
// make up exactly Digits characters.
func TestValidateIgnoresWhitespaceInsidePasscode(t *testing.T) {
	secret := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	opts := ValidateOpts{Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}
	// RFC 4226 Appendix D, counter 0.
	for _, in := range []string{"755224", " 755224\n", "755 224", "75 52 24", "755\t224", "755 224"} {
		valid, err := ValidateCustom(in, 0, secret, opts)
		require.NoError(t, err, "%q", in)
		require.True(t, valid, "%q", in)
	}
	for _, in := range []string{"755-224", "755224 1"} {
		valid, err := ValidateCustom(in, 0, secret, opts)
		require.False(t, valid, "%q", in)
		require.ErrorIs(t, err, otp.ErrValidateInputInvalidLength, "%q", in)
	}
}
