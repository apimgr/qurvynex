package db

import "regexp"

var (
	databaseCredentialPattern    = regexp.MustCompile(`(?i)(password|passwd|token|auth_token|authtoken|secret)(\s*[:=]\s*|["']\s*:\s*["'])([^&\s,;"']+)`)
	databaseURLCredentialPattern = regexp.MustCompile(`(?i)(://)[^/@\s]+@`)
)

// RedactDatabaseError returns a database error suitable for logs and status
// responses without connection credentials.
func RedactDatabaseError(err error) string {
	if err == nil {
		return "database operation failed"
	}
	message := databaseCredentialPattern.ReplaceAllString(err.Error(), "$1$2[redacted]")
	message = databaseURLCredentialPattern.ReplaceAllString(message, "$1[redacted]@")
	return message
}
