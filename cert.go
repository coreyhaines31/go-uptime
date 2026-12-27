package uptime

import (
	"math"
	"time"
)

// SecondsPerDay is the length of a day in the certificate arithmetic.
const SecondsPerDay int64 = 86400

// CertState says how a certificate's expiry compares with the warning window.
type CertState int

const (
	// CertOK expires after the warning window.
	CertOK CertState = iota
	// CertExpiring is still valid but expires within the warning window.
	CertExpiring
	// CertExpired has a notAfter in the past.
	CertExpired
)

// String returns the name used in reports: ok, expiring, or expired.
func (s CertState) String() string {
	switch s {
	case CertExpiring:
		return "expiring"
	case CertExpired:
		return "expired"
	default:
		return "ok"
	}
}

// CertInfo is what the check learned about an HTTPS URL's leaf certificate.
type CertInfo struct {
	// NotAfter is the leaf's notAfter, in Unix seconds.
	NotAfter int64
	// DaysRemaining is the whole days left, rounded down; negative once expired.
	DaysRemaining int64
	State         CertState
}

// DaysRemaining returns the whole days from now until notAfter, rounded toward
// negative infinity, so a certificate that expired one second ago has -1 days
// left, not 0.
func DaysRemaining(notAfter, now int64) int64 {
	diff := notAfter - now
	q := diff / SecondsPerDay
	if diff%SecondsPerDay < 0 {
		q--
	}
	return q
}

// CertStateAt returns CertExpired once now is past notAfter, CertExpiring when
// the time left is at most warnDays days, and CertOK otherwise.
func CertStateAt(notAfter, now int64, warnDays uint64) CertState {
	if notAfter < now {
		return CertExpired
	}
	left := notAfter - now
	// A window longer than any representable time span covers every valid certificate.
	if warnDays > uint64(math.MaxInt64/SecondsPerDay) || left <= int64(warnDays)*SecondsPerDay {
		return CertExpiring
	}
	return CertOK
}

// NewCertInfo combines DaysRemaining and CertStateAt for one certificate.
func NewCertInfo(notAfter, now int64, warnDays uint64) CertInfo {
	return CertInfo{
		NotAfter:      notAfter,
		DaysRemaining: DaysRemaining(notAfter, now),
		State:         CertStateAt(notAfter, now, warnDays),
	}
}

// FormatUnix formats Unix seconds as an RFC 3339 UTC timestamp, such as
// 2027-03-01T12:00:00Z. It covers the whole X.509 range, years 1950 to 9999.
func FormatUnix(secs int64) string {
	return time.Unix(secs, 0).UTC().Format(time.RFC3339)
}
