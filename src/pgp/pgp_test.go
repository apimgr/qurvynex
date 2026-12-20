package pgp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// testKey generates one keypair for a test, failing fast on error.
func testKey(t *testing.T) *Keypair {
	t.Helper()
	key, err := Generate("Qurvynex", "security@example.com", time.Now().UTC())
	if err != nil {
		t.Fatalf("Generate() error = %v", err)
	}
	return key
}

func TestIdentity(t *testing.T) {
	tests := []struct {
		name    string
		app     string
		email   string
		want    string
		wantSub string
	}{
		{name: "full", app: "Qurvynex", email: "security@example.com", want: "Qurvynex Security <security@example.com>"},
		{name: "no email", app: "Qurvynex", email: "", want: "Qurvynex Security"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Identity(tt.app, tt.email); got != tt.want {
				t.Errorf("Identity() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestGenerateProducesUsableKeypair(t *testing.T) {
	now := time.Now().UTC()
	key, err := Generate("Qurvynex", "security@example.com", now)
	if err != nil {
		t.Fatalf("Generate() error = %v", err)
	}
	if key.Fingerprint == "" {
		t.Error("Fingerprint is empty")
	}
	if key.PrimaryEmail() != "security@example.com" {
		t.Errorf("PrimaryEmail() = %q", key.PrimaryEmail())
	}
	wantExpiry := now.AddDate(KeyLifetimeYears, 0, 0)
	if diff := key.ExpiresAt.Sub(wantExpiry); diff > time.Hour || diff < -time.Hour {
		t.Errorf("ExpiresAt = %v, want about %v", key.ExpiresAt, wantExpiry)
	}
}

func TestArmorRoundTrip(t *testing.T) {
	key := testKey(t)

	pub, err := key.ArmorPublic()
	if err != nil {
		t.Fatalf("ArmorPublic() error = %v", err)
	}
	if !strings.HasPrefix(pub, "-----BEGIN PGP PUBLIC KEY BLOCK-----") {
		t.Errorf("public armor has wrong header: %.40q", pub)
	}
	if _, err := ParsePublic(pub); err != nil {
		t.Fatalf("ParsePublic() error = %v", err)
	}

	priv, err := key.ArmorPrivate()
	if err != nil {
		t.Fatalf("ArmorPrivate() error = %v", err)
	}
	parsed, err := ParsePrivate(priv)
	if err != nil {
		t.Fatalf("ParsePrivate() error = %v", err)
	}
	if parsed.Fingerprint != key.Fingerprint {
		t.Errorf("fingerprint changed across round trip: %s vs %s", parsed.Fingerprint, key.Fingerprint)
	}
}

func TestSealPrivateRoundTrip(t *testing.T) {
	key := testKey(t)
	armored, err := key.ArmorPrivate()
	if err != nil {
		t.Fatalf("ArmorPrivate() error = %v", err)
	}

	sealed, err := SealPrivate(armored, "installation-secret")
	if err != nil {
		t.Fatalf("SealPrivate() error = %v", err)
	}
	if strings.Contains(string(sealed), "PGP PRIVATE KEY") {
		t.Error("sealed blob leaks the armored key")
	}

	opened, err := OpenPrivate(sealed, "installation-secret")
	if err != nil {
		t.Fatalf("OpenPrivate() error = %v", err)
	}
	if opened != armored {
		t.Error("OpenPrivate() did not return the original armor")
	}

	if _, err := OpenPrivate(sealed, "wrong-secret"); err == nil {
		t.Error("OpenPrivate() with the wrong secret should fail")
	}
	if _, err := SealPrivate(armored, ""); err == nil {
		t.Error("SealPrivate() with no installation secret should fail")
	}
}

func TestEncryptDecryptArmored(t *testing.T) {
	key := testKey(t)
	pub, err := key.ArmorPublic()
	if err != nil {
		t.Fatalf("ArmorPublic() error = %v", err)
	}
	recipients, err := ParsePublic(pub)
	if err != nil {
		t.Fatalf("ParsePublic() error = %v", err)
	}

	plaintext := []byte(`{"summary":"an example finding"}`)
	armored, err := EncryptArmored(recipients, plaintext)
	if err != nil {
		t.Fatalf("EncryptArmored() error = %v", err)
	}
	if !IsArmoredMessage(armored) {
		t.Errorf("EncryptArmored() output is not an armored message: %.40q", armored)
	}
	if strings.Contains(armored, "an example finding") {
		t.Error("ciphertext contains the plaintext")
	}

	got, err := DecryptArmored(key, armored)
	if err != nil {
		t.Fatalf("DecryptArmored() error = %v", err)
	}
	if string(got) != string(plaintext) {
		t.Errorf("DecryptArmored() = %q, want %q", got, plaintext)
	}

	if _, err := EncryptArmored(nil, plaintext); err == nil {
		t.Error("EncryptArmored() with no recipients should fail")
	}
}

func TestStoreWriteReadDelete(t *testing.T) {
	store := NewStore(t.TempDir())
	if store.HasKeypair() {
		t.Fatal("HasKeypair() true on an empty store")
	}
	if _, err := store.ReadPublicKey(); err == nil {
		t.Error("ReadPublicKey() on an empty store should fail")
	}

	key := testKey(t)
	if err := store.Write(key, "installation-secret"); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	if !store.HasKeypair() {
		t.Fatal("HasKeypair() false after Write()")
	}
	if filepath.Base(store.PublicKeyPath()) != PublicKeyName {
		t.Errorf("PublicKeyPath() = %s", store.PublicKeyPath())
	}

	pub, err := store.ReadPublicKey()
	if err != nil {
		t.Fatalf("ReadPublicKey() error = %v", err)
	}
	if _, err := ParsePublic(pub); err != nil {
		t.Fatalf("stored public key does not parse: %v", err)
	}

	priv, err := store.ReadPrivateKey("installation-secret")
	if err != nil {
		t.Fatalf("ReadPrivateKey() error = %v", err)
	}
	if priv.Fingerprint != key.Fingerprint {
		t.Errorf("fingerprint = %s, want %s", priv.Fingerprint, key.Fingerprint)
	}

	if err := store.Delete(); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if store.HasKeypair() {
		t.Error("HasKeypair() true after Delete()")
	}
}

func TestStoreRetireKeepsOldKeyReadable(t *testing.T) {
	store := NewStore(t.TempDir())
	old := testKey(t)
	if err := store.Write(old, "installation-secret"); err != nil {
		t.Fatalf("Write() error = %v", err)
	}

	now := time.Now().UTC()
	if err := store.Retire(now); err != nil {
		t.Fatalf("Retire() error = %v", err)
	}
	newKey := testKey(t)
	if err := store.Write(newKey, "installation-secret"); err != nil {
		t.Fatalf("Write() error = %v", err)
	}

	prev, err := store.PreviousKey("installation-secret", now.Add(24*time.Hour))
	if err != nil {
		t.Fatalf("PreviousKey() error = %v", err)
	}
	if prev.Fingerprint != old.Fingerprint {
		t.Errorf("PreviousKey() fingerprint = %s, want %s", prev.Fingerprint, old.Fingerprint)
	}

	past := now.AddDate(0, 0, PreviousKeyGraceDays+1)
	if _, err := store.PreviousKey("installation-secret", past); err == nil {
		t.Error("PreviousKey() past the grace window should fail")
	}
}

func TestStoreCleanupExpiredRotation(t *testing.T) {
	store := NewStore(t.TempDir())
	old := testKey(t)
	now := time.Now().UTC()
	if err := store.Write(old, "installation-secret"); err != nil {
		t.Fatal(err)
	}
	if err := store.Retire(now); err != nil {
		t.Fatal(err)
	}
	removed, err := store.CleanupExpiredRotation(now.AddDate(0, 0, PreviousKeyGraceDays-1))
	if err != nil || removed {
		t.Fatalf("cleanup before expiry = (%t, %v), want (false, nil)", removed, err)
	}
	removed, err = store.CleanupExpiredRotation(now.AddDate(0, 0, PreviousKeyGraceDays+1))
	if err != nil || !removed {
		t.Fatalf("cleanup after expiry = (%t, %v), want (true, nil)", removed, err)
	}
	if _, err := store.PreviousKey("installation-secret", now.AddDate(0, 0, PreviousKeyGraceDays+2)); err == nil {
		t.Fatal("retired key still exists after cleanup")
	}
}

func TestSignPublicKeyOf(t *testing.T) {
	old := testKey(t)
	next := testKey(t)
	if err := SignPublicKeyOf(next, old, time.Now().UTC()); err != nil {
		t.Fatalf("SignPublicKeyOf() error = %v", err)
	}
	armored, err := next.ArmorPublic()
	if err != nil {
		t.Fatalf("ArmorPublic() error = %v", err)
	}
	if _, err := ParsePublic(armored); err != nil {
		t.Fatalf("cross-signed key does not parse: %v", err)
	}
}

func TestUploadURL(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{name: "bare host", in: "keys.openpgp.org", want: "https://keys.openpgp.org/vks/v1/upload"},
		{name: "https host", in: "https://keys.openpgp.org", want: "https://keys.openpgp.org/vks/v1/upload"},
		{name: "other host uses HKP", in: "keyserver.ubuntu.com", want: "https://keyserver.ubuntu.com/pks/add"},
		{name: "explicit path", in: "https://example.com/submit", want: "https://example.com/submit"},
		{name: "http rejected", in: "http://keys.openpgp.org", wantErr: true},
		{name: "empty rejected", in: "   ", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := UploadURL(tt.in)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("UploadURL(%q) error = nil, want an error", tt.in)
				}
				return
			}
			if err != nil {
				t.Fatalf("UploadURL(%q) error = %v", tt.in, err)
			}
			if got != tt.want {
				t.Errorf("UploadURL(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestSubmitUsesHKPFormBody(t *testing.T) {
	var gotType string
	var gotForm url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotType = r.Header.Get("Content-Type")
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("ReadAll() error = %v", err)
			return
		}
		gotForm, err = url.ParseQuery(string(body))
		if err != nil {
			t.Errorf("ParseQuery() error = %v", err)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	key := "-----BEGIN PGP PUBLIC KEY BLOCK-----\nkey+text\n-----END PGP PUBLIC KEY BLOCK-----"
	payload, err := json.Marshal(map[string]string{"keytext": key})
	if err != nil {
		t.Fatal(err)
	}
	if err := submit(context.Background(), server.Client(), server.URL+"/pks/add", payload); err != nil {
		t.Fatalf("submit() error = %v", err)
	}
	if gotType != "application/x-www-form-urlencoded" {
		t.Errorf("Content-Type = %q, want form encoding", gotType)
	}
	if got := gotForm.Get("keytext"); got != key {
		t.Errorf("keytext = %q, want armored public key", got)
	}
}

func TestKeyserverRetryStatePersistsAndSchedulesBackoff(t *testing.T) {
	store := &Store{Dir: t.TempDir()}
	fingerprint := strings.Repeat("A", 40)
	firstAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := store.SaveKeyserverState(fingerprint, []PublishResult{{Keyserver: "one.example", At: firstAt, Err: "network", Retryable: true}}); err != nil {
		t.Fatalf("SaveKeyserverState(first) error = %v", err)
	}
	gotFingerprint, due, err := store.DueKeyservers(firstAt.Add(publishInitialBackoff))
	if err != nil {
		t.Fatalf("DueKeyservers() error = %v", err)
	}
	if gotFingerprint != fingerprint || !reflect.DeepEqual(due, []string{"one.example"}) {
		t.Fatalf("DueKeyservers() = %q, %v; want fingerprint and due server", gotFingerprint, due)
	}
	secondAt := firstAt.Add(publishInitialBackoff)
	if err := store.SaveKeyserverState(fingerprint, []PublishResult{{Keyserver: "one.example", At: secondAt, Err: "HTTP 503", Retryable: true}}); err != nil {
		t.Fatalf("SaveKeyserverState(second) error = %v", err)
	}
	gotFingerprint, due, err = store.DueKeyservers(secondAt.Add(2 * publishInitialBackoff))
	if err != nil {
		t.Fatalf("DueKeyservers(second) error = %v", err)
	}
	if gotFingerprint != fingerprint || !reflect.DeepEqual(due, []string{"one.example"}) {
		t.Fatalf("DueKeyservers(second) = %q, %v; want server due after doubled backoff", gotFingerprint, due)
	}
	if got := retryDelay(publishMaxAttempts); got != 128*time.Minute {
		t.Errorf("retryDelay(max attempts) = %s, want 128m", got)
	}
	if got := retryDelay(16); got != publishMaxBackoff {
		t.Errorf("retryDelay(16) = %s, want cap %s", got, publishMaxBackoff)
	}
}
