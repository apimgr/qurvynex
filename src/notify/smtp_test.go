package notify

import (
	"bufio"
	"net"
	"net/smtp"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/qurvynex/src/config"
)

func TestAuthenticateRefusesCredentialsWithoutTLS(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	defer func() { _ = serverConn.Close() }()
	commands := make(chan string, 2)
	go func() {
		defer close(commands)
		_, _ = serverConn.Write([]byte("220 smtp.example.test ESMTP\r\n"))
		reader := bufio.NewReader(serverConn)
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			commands <- strings.TrimSpace(line)
			switch {
			case strings.HasPrefix(line, "EHLO "):
				_, _ = serverConn.Write([]byte("250-smtp.example.test\r\n250-AUTH CRAM-MD5 PLAIN\r\n250 OK\r\n"))
			case strings.HasPrefix(line, "QUIT"):
				_, _ = serverConn.Write([]byte("221 bye\r\n"))
				return
			}
		}
	}()
	client, err := smtp.NewClient(clientConn, "smtp.example.test")
	if err != nil {
		t.Fatalf("smtp.NewClient() error = %v", err)
	}
	err = authenticate(client, config.SMTP{Username: "operator", Password: "secret"}, "smtp.example.test")
	if err == nil || !strings.Contains(err.Error(), "TLS was not established") {
		t.Fatalf("authenticate() error = %v, want clear TLS requirement", err)
	}
	if err := client.Quit(); err != nil {
		t.Fatalf("smtp QUIT: %v", err)
	}
	for command := range commands {
		if strings.HasPrefix(command, "AUTH ") {
			t.Fatalf("SMTP AUTH sent over an unencrypted connection: %q", command)
		}
	}
}

func TestSMTPTLSVerificationPolicy(t *testing.T) {
	for _, host := range []string{
		"10.0.0.1", "172.16.0.1", "192.168.0.1", "100.64.0.1",
		"127.0.0.1", "169.254.0.1", "::1", "fc00::1", "fe80::1",
	} {
		if !smtpTLSConfig(host).InsecureSkipVerify {
			t.Errorf("smtpTLSConfig(%q) should skip verification for a private IP literal", host)
		}
	}
	for _, host := range []string{"8.8.8.8", "2001:4860:4860::8888", "mail.example.test", "private.example.test"} {
		if smtpTLSConfig(host).InsecureSkipVerify {
			t.Errorf("smtpTLSConfig(%q) must verify certificates", host)
		}
	}
}

func TestBuildMessage(t *testing.T) {
	now := time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name        string
		msg         Message
		wantHas     []string
		wantMissing []string
	}{
		{
			name: "plain message carries the required headers",
			msg: Message{
				FromName:  "qurvynex",
				FromEmail: "noreply@example.com",
				To:        []string{"ops@example.com"},
				Subject:   "Backup complete",
				Body:      "all good\n",
			},
			wantHas: []string{
				"From: qurvynex <noreply@example.com>\r\n",
				"To: ops@example.com\r\n",
				"Subject: Backup complete\r\n",
				"MIME-Version: 1.0\r\n",
				"Content-Type: multipart/alternative;boundary=",
				"Content-Type: text/plain; charset=UTF-8\r\n",
				"Content-Type: text/html; charset=UTF-8\r\n",
				"Auto-Submitted: auto-generated\r\n",
				"@example.com>",
				"\r\n\r\nall good\r\n",
			},
			wantMissing: []string{"Reply-To:"},
		},
		{
			name: "reply-to is emitted only when set",
			msg: Message{
				FromEmail: "noreply@example.com",
				To:        []string{"ops@example.com"},
				ReplyTo:   "team@example.com",
				Subject:   "s",
				Body:      "b",
			},
			wantHas: []string{"Reply-To: team@example.com\r\n"},
		},
		{
			name: "one recipient is written to the To header",
			msg: Message{
				FromEmail: "noreply@example.com",
				To:        []string{"a@example.com"},
				Subject:   "s",
				Body:      "b",
			},
			wantHas: []string{"To: a@example.com\r\n"},
		},
		{
			name: "a lone dot line is stuffed",
			msg: Message{
				FromEmail: "noreply@example.com",
				To:        []string{"a@example.com"},
				Subject:   "s",
				Body:      "line\n.\nmore\n",
			},
			wantHas: []string{"\r\n..\r\n"},
		},
		{
			name: "a body starting with a dot is stuffed",
			msg: Message{
				FromEmail: "noreply@example.com",
				To:        []string{"a@example.com"},
				Subject:   "s",
				Body:      ".hidden\n",
			},
			wantHas: []string{"\r\n\r\n..hidden\r\n"},
		},
		{
			name: "non-ascii subject is RFC 2047 encoded",
			msg: Message{
				FromEmail: "noreply@example.com",
				To:        []string{"a@example.com"},
				Subject:   "café",
				Body:      "b",
			},
			wantHas:     []string{"=?utf-8?q?"},
			wantMissing: []string{"Subject: café"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			message, err := BuildMessage(tc.msg, now)
			if err != nil {
				t.Fatalf("BuildMessage() error = %v", err)
			}
			got := strings.ReplaceAll(string(message), "\r\n ", "")
			for _, want := range tc.wantHas {
				if !strings.Contains(got, want) {
					t.Errorf("message missing %q:\n%s", want, got)
				}
			}
			for _, bad := range tc.wantMissing {
				if strings.Contains(got, bad) {
					t.Errorf("message unexpectedly contains %q:\n%s", bad, got)
				}
			}
		})
	}
}

func TestBuildMessageRejectsMultipleRecipients(t *testing.T) {
	_, err := BuildMessage(Message{
		FromEmail: "noreply@example.com",
		To:        []string{"a@example.com", "b@example.com"},
		Subject:   "s",
		Body:      "b",
	}, time.Now())
	if err == nil {
		t.Fatal("BuildMessage() error = nil, want one recipient per message")
	}
}

func TestBuildMessageRejectsHeaderInjection(t *testing.T) {
	_, err := BuildMessage(Message{
		FromEmail: "noreply@example.com",
		To:        []string{"ops@example.com"},
		Subject:   "hello\r\nBcc: attacker@evil.test",
		Body:      "body",
	}, time.Now())
	if err == nil {
		t.Fatal("BuildMessage() error = nil, want CRLF rejection")
	}
}

func TestBuildMessageRequiresSubjectAndBody(t *testing.T) {
	base := Message{
		FromEmail: "noreply@example.com",
		To:        []string{"ops@example.com"},
		Subject:   "subject",
		Body:      "body",
	}
	for name, message := range map[string]Message{
		"subject": func() Message { m := base; m.Subject = " "; return m }(),
		"body":    func() Message { m := base; m.Body = ""; return m }(),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := BuildMessage(message, time.Now()); err == nil {
				t.Fatal("BuildMessage() error = nil, want required-field error")
			}
		})
	}
}

func TestFoldHeaderWrapsAndRejectsOverlongLines(t *testing.T) {
	wrapped, err := foldHeader("Subject", strings.Repeat("word ", 20))
	if err != nil {
		t.Fatalf("foldHeader() error = %v", err)
	}
	for _, line := range strings.Split(strings.TrimSuffix(wrapped, "\r\n"), "\r\n") {
		if len(line) > 78 {
			t.Errorf("folded line is %d octets, want at most 78", len(line))
		}
	}
	if _, err := foldHeader("Subject", strings.Repeat("x", 1000)); err == nil {
		t.Fatal("foldHeader() error = nil, want 998-octet limit error")
	}
}

func TestBuildMessageWithAttachment(t *testing.T) {
	message, err := BuildMessage(Message{
		FromEmail: "noreply@example.com",
		To:        []string{"security@example.com"},
		Subject:   "Security report",
		Body:      "The encrypted report is attached.",
		Attachments: []Attachment{{
			Filename: "security-report-sec_0123456789abcdef.enc", ContentType: "application/octet-stream", Data: []byte("sealed-ciphertext"),
		}},
	}, time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("BuildMessage() error = %v", err)
	}
	got := strings.ReplaceAll(string(message), "\r\n ", "")
	for _, want := range []string{
		"Content-Type: multipart/mixed;boundary=",
		"Content-Type: multipart/alternative; boundary=",
		"Content-Type: text/plain; charset=UTF-8",
		"Content-Type: text/html; charset=UTF-8",
		"Content-Disposition: attachment; filename=security-report-sec_0123456789abcdef.enc",
		"Content-Transfer-Encoding: base64",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("message missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "sealed-ciphertext") {
		t.Errorf("attachment contains unencoded ciphertext: %s", got)
	}
}

func TestHeaderSafe(t *testing.T) {
	tests := []struct{ in, want string }{
		{"plain", "plain"},
		{"  spaced  ", "spaced"},
		{"a\r\nb", "a  b"},
		{"a\nb", "a b"},
		{"nul\x00byte", "nulbyte"},
		{"", ""},
	}

	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			if got := headerSafe(tc.in); got != tc.want {
				t.Errorf("headerSafe(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestNormalizeNewlines(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"lf becomes crlf", "a\nb", "a\r\nb"},
		{"crlf stays crlf", "a\r\nb", "a\r\nb"},
		{"mixed normalizes once", "a\r\nb\nc", "a\r\nb\r\nc"},
		{"no newline unchanged", "abc", "abc"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := normalizeNewlines(tc.in); got != tc.want {
				t.Errorf("normalizeNewlines(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestFormatAddress(t *testing.T) {
	tests := []struct{ name, dispName, addr, want string }{
		{"no display name", "", "a@example.com", "a@example.com"},
		{"with display name", "qurvynex", "a@example.com", "qurvynex <a@example.com>"},
		{"injection in display name", "a\r\nb", "a@example.com", "a  b <a@example.com>"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatAddress(tc.dispName, tc.addr); got != tc.want {
				t.Errorf("formatAddress(%q, %q) = %q, want %q", tc.dispName, tc.addr, got, tc.want)
			}
		})
	}
}
