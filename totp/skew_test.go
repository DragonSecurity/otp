package totp

import (
	"encoding/base32"
	"math"
	"testing"
	"time"

	"github.com/DragonSecurity/otp"
	"github.com/DragonSecurity/otp/hotp"
	"github.com/stretchr/testify/require"
)

// Skew checks counter-i for each step, and in int64 that goes negative near
// the epoch. Converted to uint64 it wrapped, so validating at t=0 with Skew 1
// also accepted the code for counter 2^64-1. A time before the epoch made the
// base counter itself negative and wrapped the same way.
func TestValidateSkewDoesNotWrapBelowCounterZero(t *testing.T) {
	secret := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	wrapped, err := hotp.GenerateCodeCustom(secret, math.MaxUint64, hotp.ValidateOpts{Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	require.NoError(t, err)

	for _, tc := range []struct {
		name string
		at   time.Time
		skew uint
	}{
		{"t=0 with skew 1", time.Unix(0, 0), 1},
		{"t=59s with skew 2", time.Unix(59, 0), 2},
		{"t=-30s with no skew", time.Unix(-30, 0), 0},
	} {
		valid, err := ValidateCustom(wrapped, secret, tc.at, ValidateOpts{Period: 30, Skew: tc.skew, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
		require.NoError(t, err, tc.name)
		require.False(t, valid, "%s: accepted the code for counter 2^64-1", tc.name)
	}

	// Skew still reaches the counters that do exist: at t=30s (counter 1),
	// Skew 1 accepts counter 0.
	prev, err := GenerateCodeCustom(secret, time.Unix(0, 0), ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	require.NoError(t, err)
	valid, err := ValidateCustom(prev, secret, time.Unix(30, 0), ValidateOpts{Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	require.NoError(t, err)
	require.True(t, valid, "skew 1 at counter 1 must still accept counter 0")
}
