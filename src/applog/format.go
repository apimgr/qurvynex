package applog

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// timeRFC3339 formats t the way AI.md PART 11 "Log Format Details"
// requires for text/logfmt lines: RFC 3339 with a timezone offset.
func timeRFC3339(t time.Time) string {
	return t.Format(time.RFC3339)
}

// sanitizeLine strips the characters that would let attacker-controlled
// input (a request path, User-Agent, or Referer) forge additional log
// records or corrupt a line-oriented parser: CR, LF, and NUL are replaced
// with a space. Every formatter in this file runs untrusted values through
// it, except where the value is already quoted with strconv.Quote (which
// escapes them itself).
func sanitizeLine(v string) string {
	return strings.NewReplacer("\r", " ", "\n", " ", "\x00", " ").Replace(v)
}

// FormatText renders a server/error/debug log line, per AI.md PART 11
// "Text Log Format": "2024-10-10T13:55:36-04:00 [INFO] Server started on
// :8080".
func FormatText(t time.Time, level, msg string) string {
	return fmt.Sprintf("%s [%s] %s\n", timeRFC3339(t), strings.ToUpper(level), sanitizeLine(msg))
}

// FormatLogfmt renders an app.log line, per AI.md PART 11 "app.log
// (logfmt) — example line": space-separated key=value pairs, RFC 3339
// timestamp, values containing spaces or `=` quoted.
func FormatLogfmt(t time.Time, level, msg string, fields map[string]string) string {
	var b strings.Builder
	b.WriteString("time=")
	b.WriteString(timeRFC3339(t))
	b.WriteString(" level=")
	b.WriteString(strings.ToUpper(level))
	b.WriteString(" msg=")
	b.WriteString(logfmtQuote(msg))

	for _, k := range sortedKeys(fields) {
		b.WriteByte(' ')
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(logfmtQuote(fields[k]))
	}
	b.WriteByte('\n')
	return b.String()
}

// logfmtQuote quotes v with double quotes if it contains a space, `=`, or
// a double quote; otherwise returns it unquoted.
func logfmtQuote(v string) string {
	if strings.ContainsAny(v, " =\"") {
		return strconv.Quote(v)
	}
	return v
}

// sortedKeys returns m's keys in a stable (sorted) order so logfmt/JSON
// output is deterministic and diff-friendly.
func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j-1] > keys[j]; j-- {
			keys[j-1], keys[j] = keys[j], keys[j-1]
		}
	}
	return keys
}

// AccessLogEntry captures one HTTP request for access.log, per AI.md
// PART 11 "Access Log Formats".
type AccessLogEntry struct {
	IP         string
	Time       time.Time
	Method     string
	Path       string
	Protocol   string
	Status     int
	Size       int64
	Query      string
	Latency    string
	LatencyMS  string
	Referer    string
	UserAgent  string
	FQDN       string
	RequestID  string
	Custom     string
	TLSVersion string
	Country    string
	ASN        string
}

// FormatApache renders e in Apache Combined Log Format (access.log
// default), per AI.md PART 11 "Access Log Formats".
func FormatApache(e AccessLogEntry) string {
	referer := e.Referer
	if referer == "" {
		referer = "-"
	}
	ua := e.UserAgent
	if ua == "" {
		ua = "-"
	}
	proto := e.Protocol
	if proto == "" {
		proto = "HTTP/1.1"
	}
	requestID := ""
	if e.RequestID != "" {
		requestID = " request_id=" + sanitizeLine(e.RequestID)
	}
	return fmt.Sprintf("%s - - [%s] \"%s %s %s\" %d %d \"%s\" \"%s\"%s\n",
		sanitizeLine(e.IP), e.Time.Format("02/Jan/2006:15:04:05 -0700"),
		sanitizeLine(e.Method), sanitizeLine(e.Path), sanitizeLine(proto),
		e.Status, e.Size, sanitizeLine(referer), sanitizeLine(ua), requestID)
}

// FormatNginx renders e in Nginx Common Log Format, per AI.md PART 11
// "Access Log Formats".
func FormatNginx(e AccessLogEntry) string {
	proto := e.Protocol
	if proto == "" {
		proto = "HTTP/1.1"
	}
	requestID := ""
	if e.RequestID != "" {
		requestID = " request_id=" + sanitizeLine(e.RequestID)
	}
	return fmt.Sprintf("%s - - [%s] \"%s %s %s\" %d %d%s\n",
		sanitizeLine(e.IP), e.Time.Format("02/Jan/2006:15:04:05 -0700"),
		sanitizeLine(e.Method), sanitizeLine(e.Path), sanitizeLine(proto),
		e.Status, e.Size, requestID)
}

// FormatAccessJSON renders e as structured JSON, per AI.md PART 11
// "Access Log Formats" -> `json`.
func FormatAccessJSON(e AccessLogEntry) string {
	return fmt.Sprintf(
		`{"ip":%s,"time":%s,"method":%s,"path":%s,"status":%d,"size":%d,"ua":%s,"request_id":%s}`+"\n",
		jsonString(e.IP), jsonString(e.Time.UTC().Format(time.RFC3339)),
		jsonString(e.Method), jsonString(e.Path), e.Status, e.Size, jsonString(e.UserAgent), jsonString(e.RequestID))
}

// FormatAccessCustom renders the configured custom access format, per AI.md
// PART 11 "Custom Format Variables". A request ID is appended when the
// operator's format does not include its placeholder.
func FormatAccessCustom(e AccessLogEntry) string {
	if e.Custom == "" {
		return FormatApache(e)
	}
	values := map[string]string{
		"{remote_ip}":   e.IP,
		"{method}":      e.Method,
		"{path}":        e.Path,
		"{query}":       e.Query,
		"{status}":      strconv.Itoa(e.Status),
		"{bytes}":       strconv.FormatInt(e.Size, 10),
		"{latency}":     e.Latency,
		"{latency_ms}":  e.LatencyMS,
		"{user_agent}":  e.UserAgent,
		"{referer}":     e.Referer,
		"{fqdn}":        e.FQDN,
		"{request_id}":  e.RequestID,
		"{protocol}":    e.Protocol,
		"{time}":        e.Time.Format("15:04:05"),
		"{date}":        e.Time.Format("2006-01-02"),
		"{datetime}":    e.Time.Format(time.RFC3339),
		"{tls_version}": e.TLSVersion,
		"{country}":     e.Country,
		"{asn}":         e.ASN,
	}
	result := e.Custom
	for key, value := range values {
		result = strings.ReplaceAll(result, key, sanitizeLine(value))
	}
	if e.RequestID != "" && !strings.Contains(e.Custom, "{request_id}") {
		result += " request_id=" + sanitizeLine(e.RequestID)
	}
	return sanitizeLine(result) + "\n"
}

// jsonString returns v as a double-quoted, escaped JSON string literal.
func jsonString(v string) string {
	return strconv.Quote(v)
}

// FormatSyslogRFC3164 renders an auth.log line, per AI.md PART 11
// "auth.log (syslog RFC 3164) — example line": "<MMM DD HH:MM:SS>
// <hostname> <program>[<pid>]:" followed by structured message.
func FormatSyslogRFC3164(hostname, program string, pid int, t time.Time, message string) string {
	return fmt.Sprintf("%s %s %s[%d]: %s\n", t.Format("Jan  2 15:04:05"),
		sanitizeLine(hostname), sanitizeLine(program), pid, sanitizeLine(message))
}

// FormatFail2ban renders a security.log line, per AI.md PART 11
// "Fail2ban Format": "2024-10-10T13:55:36-04:00 [security] Failed
// authentication attempt from 192.168.1.100".
func FormatFail2ban(t time.Time, message string) string {
	return fmt.Sprintf("%s [security] %s\n", timeRFC3339(t), sanitizeLine(message))
}

// FormatSecurity renders a security event in the configured security.log
// format. Event data is sanitized before it enters any line-oriented format.
func FormatSecurity(format string, t time.Time, event, ip, user string) string {
	return FormatSecurityFields(format, t, event, map[string]string{"ip": ip, "user": user})
}

// FormatSecurityEntry renders only the allowlisted metadata for an audited
// security event; report bodies and unreviewed details never enter this log.
func FormatSecurityEntry(format string, entry Entry) string {
	fields := map[string]string{}
	if entry.Actor.IP != "" {
		fields["ip"] = entry.Actor.IP
	}
	allowed := map[string][]string{
		"security.audit_chain_broken":          {"file", "line", "reason"},
		"security.browser_report":              {"route", "media_type", "report_count"},
		"security.cookie_signing_key_rotated":  {"operator_reason", "recovered"},
		"security.csp_violation":               {"blocked_uri", "violated_directive"},
		"security.country_blocked":             {"country"},
		"security.csrf_failure":                {"endpoint", "reason"},
		"security.encryption_key_rotated":      {"operator_reason"},
		"security.installation_secret_rotated": {"operator_reason"},
		"security.ip_allowlisted":              {"cidr", "description"},
		"security.ip_allowlist_removed":        {"cidr"},
		"security.ip_blocked":                  {"reason", "duration"},
		"security.ip_unblocked":                {"reason"},
		"security.private_key_exported":        {"os_user", "reason"},
		"security.rate_limit_exceeded":         {"endpoint", "limit"},
		"security.report_received":             {"tracking_id", "notified", "severity", "component"},
		"security.report_exported":             {"tracking_id"},
		"security.report_updated":              {"tracking_id", "old_status", "new_status", "cve_id"},
		"security.security_id_invalid":         {"user_agent", "supplied_id_hash"},
		"security.suspicious_activity":         {"activity_type", "details"},
	}
	for _, key := range allowed[entry.Event] {
		if value, ok := entry.Details[key]; ok {
			if text, ok := securityFieldString(value); ok {
				fields[key] = text
			}
		}
	}
	return FormatSecurityFields(format, entry.Time, entry.Event, fields)
}

func securityFieldString(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return v, true
	case bool:
		return strconv.FormatBool(v), true
	case int:
		return strconv.Itoa(v), true
	case int64:
		return strconv.FormatInt(v, 10), true
	case uint64:
		return strconv.FormatUint(v, 10), true
	default:
		return "", false
	}
}

// FormatSecurityFields renders a security event and its sanitized fields in
// the configured security.log format.
func FormatSecurityFields(format string, t time.Time, event string, fields map[string]string) string {
	event = sanitizeLine(event)
	cleanFields := make(map[string]string, len(fields))
	for key, value := range fields {
		cleanFields[sanitizeLine(key)] = sanitizeLine(value)
	}
	ip := cleanFields["ip"]
	user := cleanFields["user"]
	message := event
	switch event {
	case "security.auth_failure":
		if user == "" {
			user = "unknown"
		}
		message = "Failed login attempt from " + ip + " for user " + user
	case "security.rate_limit_exceeded":
		message = "Rate limit exceeded from " + ip
	default:
		for _, key := range sortedKeys(cleanFields) {
			message += " " + key + "=" + cleanFields[key]
		}
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "fail2ban":
		return FormatFail2ban(t, message)
	case "syslog":
		return FormatSyslogRFC5424(12, t, "-", "shortner", "-", event, message)
	case "cef":
		severity := 5
		cleanFields["msg"] = message
		return FormatCEF("apimgr", "shortner", "1", severity, event, message, cleanFields)
	case "json":
		cleanFields["event"] = event
		cleanFields["level"] = "WARN"
		cleanFields["time"] = t.UTC().Format(time.RFC3339)
		var b strings.Builder
		b.WriteByte('{')
		for i, key := range sortedKeys(cleanFields) {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(jsonString(key))
			b.WriteByte(':')
			b.WriteString(jsonString(cleanFields[key]))
		}
		b.WriteString("}\n")
		return b.String()
	default:
		return FormatText(t, "WARN", "[security] "+message)
	}
}

// FormatSyslogRFC5424 renders one RFC 5424 event using the default security
// facility and the supplied application fields.
func FormatSyslogRFC5424(priority int, t time.Time, hostname, app, pid, msgID, message string) string {
	return fmt.Sprintf("<%d>1 %s %s %s %s %s - %s\n", priority,
		t.UTC().Format(time.RFC3339Nano), sanitizeLine(hostname), sanitizeLine(app),
		sanitizeLine(pid), sanitizeLine(msgID), sanitizeLine(message))
}

// FormatCEF renders a minimal ArcSight Common Event Format line for
// security.log, per AI.md PART 11 "Security Log Formats" -> `cef`.
// vendor/product/version identify this application as the CEF device.
func FormatCEF(vendor, product, version string, severity int, event, message string, extension map[string]string) string {
	var ext strings.Builder
	for i, k := range sortedKeys(extension) {
		if i > 0 {
			ext.WriteByte(' ')
		}
		ext.WriteString(k)
		ext.WriteByte('=')
		ext.WriteString(cefEscape(extension[k]))
	}
	return fmt.Sprintf("CEF:0|%s|%s|%s|%s|%s|%d|%s\n",
		cefHeaderEscape(vendor), cefHeaderEscape(product), cefHeaderEscape(version),
		cefHeaderEscape(event), cefHeaderEscape(message), severity, ext.String())
}

// cefHeaderEscape escapes the CEF header-field reserved characters (`\`
// and `|`) and flattens newlines, per the CEF specification. Header
// fields use different escaping rules from extension fields, where `=` is
// reserved instead of `|` (see cefEscape).
func cefHeaderEscape(v string) string {
	v = strings.ReplaceAll(v, "\\", "\\\\")
	v = strings.ReplaceAll(v, "|", "\\|")
	return sanitizeLine(v)
}

// cefEscape escapes CEF extension-field reserved characters (`=`, `\`,
// newline), per the CEF specification.
func cefEscape(v string) string {
	v = strings.ReplaceAll(v, "\\", "\\\\")
	v = strings.ReplaceAll(v, "=", "\\=")
	v = strings.ReplaceAll(v, "\n", "\\n")
	v = strings.ReplaceAll(v, "\r", "\\r")
	return v
}
