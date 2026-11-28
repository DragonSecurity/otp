package hotp

import (
	"encoding/base32"
	"testing"

	"github.com/DragonSecurity/otp"
	"github.com/stretchr/testify/require"
)

// Digits often comes from an otpauth URL (Key.Digits), so it is untrusted.
// The truncated value is below 2^31, so it never has more than 10 digits.
// Out of range used to panic (a negative count reached value % 0) or build
// a code as long as the count asked for (one byte per digit).
func TestGenerateRejectsOutOfRangeDigits(t *testing.T) {
	secret := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	for _, d := range []otp.Digits{-1, 11, 1_000_000} {
		require.NotPanics(t, func() {
			code, err := GenerateCodeCustom(secret, 0, ValidateOpts{Digits: d, Algorithm: otp.AlgorithmSHA1})
			require.ErrorIs(t, err, otp.ErrInvalidDigits, "digits %d", d)
			require.Empty(t, code, "digits %d", d)
		}, "digits %d", d)
	}
	for _, d := range []otp.Digits{0, 1, 6, 8, 10} { // 0 still means the default, six
		code, err := GenerateCodeCustom(secret, 0, ValidateOpts{Digits: d, Algorithm: otp.AlgorithmSHA1})
		require.NoError(t, err, "digits %d", d)
		want := d.Length()
		if d == 0 {
			want = 6
		}
		require.Len(t, code, want, "digits %d", d)
	}
}
