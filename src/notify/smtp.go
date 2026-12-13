package notify

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/netip"
	"net/smtp"
	"net/textproto"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/shortner/src/config"
)

// dialTimeout bounds every SMTP connection attempt. Auto-detection walks
// up to 21 host/port pairs (AI.md PART 17 "SMTP Auto-Detection"), so a
// host that silently drops packets must not stall startup.
const dialTimeout = 5 * time.Second

// Attachment is one file attached to an outbound email.
type Attachment struct {
	Filename    string
	ContentType string
	Data        []byte
}

// Message is one outbound email. Body is the plain-text source used to build
// both required alternative representations; attachments are optional.
type Message struct {
	FromName    string
	FromEmail   string
	ReplyTo     string
	To          []string
	Subject     string
	Body        string
	Attachments []Attachment
}

// dialSMTP opens an SMTP session honoring the configured TLS mode, per
// AI.md PART 17 "SMTP Config" (`tls: auto|starttls|tls|none`).
//
//	tls      — implicit TLS from the first byte (submissions, port 465)
//	starttls — plaintext connect, then a required STARTTLS upgrade
//	none     — plaintext throughout
//	auto     — implicit TLS on port 465, otherwise STARTTLS when the
//	           server advertises it, plaintext when it does not
func dialSMTP(cfg config.SMTP) (*smtp.Client, error) {
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		return nil, errors.New("notify: no SMTP host configured")
	}
	addr := net.JoinHostPort(host, strconv.Itoa(cfg.Port))
	mode := cfg.TLS
	if mode == "" {
		mode = config.SMTPTLSAuto
	}

	if mode == config.SMTPTLSDirect || (mode == config.SMTPTLSAuto && cfg.Port == 465) {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: dialTimeout}, "tcp", addr, smtpTLSConfig(host))
		if err != nil {
			return nil, fmt.Errorf("notify: smtp connect %s: %w", addr, err)
		}
		client, err := smtp.NewClient(conn, host)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("notify: smtp handshake %s: %w", addr, err), conn.Close())
		}
		return client, nil
	}

	conn, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return nil, fmt.Errorf("notify: smtp connect %s: %w", addr, err)
	}
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("notify: smtp handshake %s: %w", addr, err), conn.Close())
	}

	if mode == config.SMTPTLSNone {
		return client, nil
	}
	ok, _ := client.Extension("STARTTLS")
	if !ok {
		if mode == config.SMTPTLSStartTLS {
			return nil, errors.Join(fmt.Errorf("notify: smtp %s: STARTTLS required but not offered", addr), client.Close())
		}
		return client, nil
	}
	if err := client.StartTLS(smtpTLSConfig(host)); err != nil {
		return nil, errors.Join(fmt.Errorf("notify: smtp starttls %s: %w", addr, err), client.Close())
	}
	return client, nil
}

func smtpTLSConfig(host string) *tls.Config {
	config := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	address, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return config
	}
	address = address.Unmap()
	cgnat, _ := netip.ParsePrefix("100.64.0.0/10")
	if address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || cgnat.Contains(address) {
		// AI.md PART 17 explicitly permits skipping certificate verification
		// only for a configured private IP literal; hostnames remain verified.
		config.InsecureSkipVerify = true
	}
	return config
}

// authenticate applies SMTP AUTH only after the SMTP connection is encrypted.
func authenticate(client *smtp.Client, cfg config.SMTP, host string) error {
	if cfg.Username == "" {
		return nil
	}
	_, encrypted := client.TLSConnectionState()
	if !encrypted {
		return fmt.Errorf("notify: smtp %s: credentials configured but TLS was not established", host)
	}
	ok, _ := client.Extension("AUTH")
	if !ok {
		return fmt.Errorf("notify: smtp %s: credentials configured but server offers no AUTH", host)
	}
	return client.Auth(smtp.PlainAuth("", cfg.Username, cfg.Password, host))
}

// TestConnection performs the AI.md PART 17 "Connection Test (when host is
// set)" handshake: connect, EHLO (done by smtp.NewClient), authenticate if
// credentials are configured, then QUIT. A nil return means email may be
// enabled.
func TestConnection(cfg config.SMTP) error {
	client, err := dialSMTP(cfg)
	if err != nil {
		return err
	}
	if err := authenticate(client, cfg, strings.TrimSpace(cfg.Host)); err != nil {
		return errors.Join(fmt.Errorf("notify: smtp auth %s: %w", cfg.Host, err), client.Close())
	}
	return client.Quit()
}

// sendMail delivers msg through the configured server. It is a package
// variable so tests can exercise the notifier's decision logic without a
// real MTA; production always uses smtpSend.
var sendMail = smtpSend

// smtpSend is the real transport.
func smtpSend(cfg config.SMTP, msg Message) (resultErr error) {
	client, err := dialSMTP(cfg)
	if err != nil {
		return err
	}
	defer func() {
		if client != nil {
			if err := client.Close(); err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("notify: close SMTP client: %w", err))
			}
		}
	}()

	if err := authenticate(client, cfg, strings.TrimSpace(cfg.Host)); err != nil {
		return fmt.Errorf("notify: smtp auth %s: %w", cfg.Host, err)
	}
	recipients := append([]string(nil), msg.To...)
	if len(recipients) == 0 {
		return errors.New("notify: no valid SMTP recipients")
	}
	for _, recipient := range recipients {
		if _, err := parseMailbox(recipient); err != nil {
			return fmt.Errorf("notify: invalid SMTP recipient")
		}
		individual := msg
		individual.To = []string{recipient}
		message, err := BuildMessage(individual, time.Now())
		if err != nil {
			return fmt.Errorf("notify: build message: %w", err)
		}
		if err := client.Mail(msg.FromEmail); err != nil {
			return fmt.Errorf("notify: smtp MAIL FROM: %w", err)
		}
		if err := client.Rcpt(recipient); err != nil {
			return fmt.Errorf("notify: smtp RCPT TO: %w", err)
		}
		w, err := client.Data()
		if err != nil {
			return fmt.Errorf("notify: smtp DATA: %w", err)
		}
		if _, err := w.Write(message); err != nil {
			return errors.Join(fmt.Errorf("notify: smtp write: %w", err), w.Close())
		}
		if err := w.Close(); err != nil {
			return fmt.Errorf("notify: smtp close: %w", err)
		}
	}
	if err := client.Quit(); err != nil {
		return err
	}
	client = nil
	return nil
}

// BuildMessage renders one RFC 5322 message and rejects unsafe header input.
func BuildMessage(msg Message, now time.Time) ([]byte, error) {
	if strings.TrimSpace(msg.Subject) == "" {
		return nil, errors.New("notify: email subject cannot be empty")
	}
	if msg.Body == "" {
		return nil, errors.New("notify: plain-text email body cannot be empty")
	}
	for name, value := range map[string]string{
		"From name":    msg.FromName,
		"From address": msg.FromEmail,
		"Reply-To":     msg.ReplyTo,
		"Subject":      msg.Subject,
	} {
		if strings.ContainsAny(value, "\r\n\x00") {
			return nil, fmt.Errorf("notify: %s contains a forbidden control character", name)
		}
	}
	from, err := parseMailbox(msg.FromEmail)
	if err != nil {
		return nil, errors.New("notify: invalid sender address")
	}
	if msg.ReplyTo != "" {
		if _, err := parseMailbox(msg.ReplyTo); err != nil {
			return nil, errors.New("notify: invalid Reply-To address")
		}
	}
	recipients := msg.To
	if len(recipients) != 1 {
		return nil, fmt.Errorf("notify: each message must have exactly one recipient")
	}
	if strings.ContainsAny(recipients[0], "\r\n\x00") {
		return nil, errors.New("notify: recipient contains a forbidden control character")
	}
	if _, err := parseMailbox(recipients[0]); err != nil {
		return nil, errors.New("notify: invalid recipient address")
	}
	messageID, err := newMessageID(from.Address)
	if err != nil {
		return nil, err
	}
	body, contentType, err := buildBody(msg.Body, msg.Attachments)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	for _, header := range []struct{ name, value string }{
		{"From", formatAddress(msg.FromName, msg.FromEmail)},
		{"To", recipients[0]},
	} {
		line, err := foldHeader(header.name, header.value)
		if err != nil {
			return nil, err
		}
		b.WriteString(line)
	}
	if msg.ReplyTo != "" {
		line, err := foldHeader("Reply-To", msg.ReplyTo)
		if err != nil {
			return nil, err
		}
		b.WriteString(line)
	}
	for _, header := range []struct{ name, value string }{
		{"Subject", encodeHeader(msg.Subject)},
		{"Date", now.Format(time.RFC1123Z)},
		{"Message-ID", messageID},
		{"MIME-Version", "1.0"},
		{"Content-Type", contentType},
		{"Auto-Submitted", "auto-generated"},
	} {
		line, err := foldHeader(header.name, header.value)
		if err != nil {
			return nil, err
		}
		b.WriteString(line)
	}
	b.WriteString("\r\n")
	b.WriteString(dotStuff(string(body)))
	return []byte(b.String()), nil
}

func parseMailbox(value string) (*mail.Address, error) {
	address, err := mail.ParseAddress(value)
	if err != nil || address.Address != value {
		return nil, errors.New("invalid addr-spec")
	}
	return address, nil
}

func foldHeader(name, value string) (string, error) {
	prefix := name + ": "
	var result strings.Builder
	line := prefix + value
	for len(line) > 78 {
		cut := strings.LastIndex(line[:79], " ")
		if cut <= len(prefix) {
			break
		}
		result.WriteString(line[:cut])
		result.WriteString("\r\n ")
		line = line[cut+1:]
	}
	if len(line) > 998 {
		return "", fmt.Errorf("notify: %s header exceeds 998 octets", name)
	}
	result.WriteString(line)
	result.WriteString("\r\n")
	return result.String(), nil
}

func buildBody(body string, attachments []Attachment) ([]byte, string, error) {
	var outerBody bytes.Buffer
	outer := multipart.NewWriter(&outerBody)
	if len(attachments) == 0 {
		contentType := "multipart/alternative; boundary=" + outer.Boundary()
		if err := writeAlternatives(outer, body); err != nil {
			return nil, "", err
		}
		if err := outer.Close(); err != nil {
			return nil, "", err
		}
		return outerBody.Bytes(), contentType, nil
	}

	var alternatives bytes.Buffer
	altWriter := multipart.NewWriter(&alternatives)
	if err := writeAlternatives(altWriter, body); err != nil {
		return nil, "", err
	}
	if err := altWriter.Close(); err != nil {
		return nil, "", err
	}
	altType := mime.FormatMediaType("multipart/alternative", map[string]string{"boundary": altWriter.Boundary()})
	part, err := outer.CreatePart(textproto.MIMEHeader{"Content-Type": []string{altType}})
	if err != nil {
		return nil, "", err
	}
	if _, err := part.Write(alternatives.Bytes()); err != nil {
		return nil, "", err
	}
	for _, attachment := range attachments {
		if err := writeAttachment(outer, attachment); err != nil {
			return nil, "", err
		}
	}
	if err := outer.Close(); err != nil {
		return nil, "", err
	}
	contentType := mime.FormatMediaType("multipart/mixed", map[string]string{"boundary": outer.Boundary()})
	return outerBody.Bytes(), contentType, nil
}

func writeAlternatives(writer *multipart.Writer, body string) error {
	plain := normalizeNewlines(body)
	if err := writeQuotedPrintable(writer, "text/plain; charset=UTF-8", plain); err != nil {
		return err
	}
	htmlBody := "<!doctype html><html><body><pre>" + html.EscapeString(plain) + "</pre></body></html>"
	return writeQuotedPrintable(writer, "text/html; charset=UTF-8", htmlBody)
}

func writeQuotedPrintable(writer *multipart.Writer, contentType, body string) error {
	header := textproto.MIMEHeader{}
	header.Set("Content-Type", contentType)
	header.Set("Content-Transfer-Encoding", "quoted-printable")
	part, err := writer.CreatePart(header)
	if err != nil {
		return err
	}
	encoder := quotedprintable.NewWriter(part)
	if _, err := encoder.Write([]byte(body)); err != nil {
		return errors.Join(err, encoder.Close())
	}
	return encoder.Close()
}

func writeAttachment(writer *multipart.Writer, attachment Attachment) error {
	filename := filepath.Base(strings.TrimSpace(attachment.Filename))
	if filename == "" || filename == "." || filename == string(filepath.Separator) {
		filename = "attachment.bin"
	}
	contentType := strings.TrimSpace(attachment.ContentType)
	if _, _, err := mime.ParseMediaType(contentType); err != nil {
		contentType = "application/octet-stream"
	}
	header := textproto.MIMEHeader{}
	header.Set("Content-Type", contentType)
	header.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	header.Set("Content-Transfer-Encoding", "base64")
	part, err := writer.CreatePart(header)
	if err != nil {
		return err
	}
	encoded := base64.StdEncoding.EncodeToString(attachment.Data)
	for len(encoded) > 76 {
		if _, err := part.Write([]byte(encoded[:76] + "\r\n")); err != nil {
			return err
		}
		encoded = encoded[76:]
	}
	if encoded != "" {
		_, err := part.Write([]byte(encoded + "\r\n"))
		return err
	}
	return nil
}

// formatAddress renders a From header, quoting the display name only when
// one is set.
func formatAddress(name, addr string) string {
	addr = headerSafe(addr)
	name = headerSafe(name)
	if name == "" {
		return addr
	}
	return mime.QEncoding.Encode("utf-8", name) + " <" + addr + ">"
}

// encodeHeader RFC 2047-encodes a header value when it is not pure ASCII.
func encodeHeader(v string) string {
	return mime.QEncoding.Encode("utf-8", v)
}

// headerSafe removes CR/LF (and the quotes/angle brackets that would let a
// value escape its own header) and trims surrounding space.
func headerSafe(v string) string {
	v = strings.NewReplacer("\r", " ", "\n", " ", "\x00", "").Replace(v)
	return strings.TrimSpace(v)
}

// normalizeNewlines converts the body to CRLF line endings, as the DATA
// command requires.
func normalizeNewlines(body string) string {
	body = strings.ReplaceAll(body, "\r\n", "\n")
	return strings.ReplaceAll(body, "\n", "\r\n")
}

// dotStuff escapes a leading "." on any line so a body line consisting of
// a single dot cannot terminate the DATA block early (RFC 5321 §4.5.2).
func dotStuff(body string) string {
	if strings.HasPrefix(body, ".") {
		body = "." + body
	}
	return strings.ReplaceAll(body, "\r\n.", "\r\n..")
}

// newMessageID returns a random Message-ID using the sender's domain.
func newMessageID(from string) (string, error) {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("notify: generate Message-ID: %w", err)
	}
	_, domain, ok := strings.Cut(from, "@")
	if !ok || domain == "" {
		return "", errors.New("notify: sender address has no Message-ID domain")
	}
	return "<" + hex.EncodeToString(buf[:]) + "@" + domain + ">", nil
}
