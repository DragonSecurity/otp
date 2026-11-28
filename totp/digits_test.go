package totp

import (
	"testing"
	"time"

	"github.com/DragonSecurity/otp"
	"github.com/stretchr/testify/require"
)

// The path an integrator importing a user's otpauth URL takes: digits=2^64-1
// parses to Digits(-1), which panicked with "integer divide by zero".
func TestGenerateFromURLWithHostileDigits(t *testing.T) {
	for _, d := range []string{"18446744073709551615", "1000000"} {
		k, err := otp.NewKeyFromURL("otpauth://totp/Acme:alice?secret=JBSWY3DPEHPK3PXP&digits=" + d)
		require.NoError(t, err)
		require.NotPanics(t, func() {
			_, err := GenerateCodeCustom(k.Secret(), time.Unix(0, 0), ValidateOpts{Digits: k.Digits(), Algorithm: otp.AlgorithmSHA1})
			require.ErrorIs(t, err, otp.ErrInvalidDigits, "digits=%s", d)
		}, "digits=%s", d)
	}
}
