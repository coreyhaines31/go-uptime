package uptime

import (
	"math"
	"testing"
)

// 2027-01-01T00:00:00Z, computed independently: 20819 days after the epoch.
const jan1of2027 int64 = 1798761600

func TestDaysRemainingRoundsDownAndGoesNegativeOnceExpired(t *testing.T) {
	cases := []struct {
		notAfter int64
		want     int64
	}{
		{jan1of2027 + 14*SecondsPerDay, 14},
		{jan1of2027 + 14*SecondsPerDay - 1, 13},
		{jan1of2027 + 1, 0},
		{jan1of2027, 0},
		{jan1of2027 - 1, -1},
		{jan1of2027 - SecondsPerDay, -1},
		{jan1of2027 - SecondsPerDay - 1, -2},
	}
	for _, c := range cases {
		if got := DaysRemaining(c.notAfter, jan1of2027); got != c.want {
			t.Errorf("DaysRemaining(now%+d s) = %d, want %d", c.notAfter-jan1of2027, got, c.want)
		}
	}
}

func TestCertificateExpiringExactlyAtWarningEdgeIsExpiring(t *testing.T) {
	now := jan1of2027
	cases := []struct {
		notAfter int64
		warn     uint64
		want     CertState
	}{
		{now + 14*SecondsPerDay + 1, 14, CertOK},
		{now + 14*SecondsPerDay, 14, CertExpiring},
		{now + 1, 14, CertExpiring},
		{now, 14, CertExpiring},
		{now - 1, 14, CertExpired},
		// A zero-day window only flags expired certificates.
		{now + 1, 0, CertOK},
		{now - 1, 0, CertExpired},
		// A window too large to multiply out still means "expiring", not overflow.
		{now + 9000*SecondsPerDay, math.MaxUint64, CertExpiring},
	}
	for _, c := range cases {
		if got := CertStateAt(c.notAfter, now, c.warn); got != c.want {
			t.Errorf("CertStateAt(now%+d s, warn %d) = %v, want %v", c.notAfter-now, c.warn, got, c.want)
		}
	}
}

func TestExpiryDatesFormatAsRFC3339UTCAcrossTheX509Range(t *testing.T) {
	cases := []struct {
		secs int64
		want string
	}{
		{0, "1970-01-01T00:00:00Z"},
		{jan1of2027, "2027-01-01T00:00:00Z"},
		{jan1of2027 - 1, "2026-12-31T23:59:59Z"},
		{1835442309, "2028-02-29T13:05:09Z"},   // leap day
		{-631152000, "1950-01-01T00:00:00Z"},   // earliest X.509 UTCTime
		{253402300799, "9999-12-31T23:59:59Z"}, // "no well-defined expiration"
	}
	for _, c := range cases {
		if got := FormatUnix(c.secs); got != c.want {
			t.Errorf("FormatUnix(%d) = %q, want %q", c.secs, got, c.want)
		}
	}
}

func TestCertStateNames(t *testing.T) {
	for s, want := range map[CertState]string{CertOK: "ok", CertExpiring: "expiring", CertExpired: "expired"} {
		if s.String() != want {
			t.Errorf("%d.String() = %q, want %q", s, s.String(), want)
		}
	}
}
