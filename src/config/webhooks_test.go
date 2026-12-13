package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnsureWebhookSecretsAndSaveSeparately(t *testing.T) {
	cfg := Default("")
	endpoint := "https://discord.example/webhook?token=endpoint-secret"
	cfg.Server.Contact.Admin.Webhooks = map[string]string{"discord": endpoint}
	generated, err := EnsureWebhookSecrets(cfg)
	if err != nil {
		t.Fatal(err)
	}
	secret := cfg.Server.Contact.Admin.Webhooks["discord_secret"]
	if len(generated) != 1 || generated[0] != "contact.admin.webhooks_discord_secret" || len(secret) != 64 {
		t.Fatalf("generated=%v secret length=%d", generated, len(secret))
	}
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	serverYAML, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverYAML), secret) || strings.Contains(string(serverYAML), endpoint) {
		t.Fatal("webhook credential was written to server.yml")
	}
	secretYAML, err := os.ReadFile(filepath.Join(filepath.Dir(path), "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretYAML), secret) || !strings.Contains(string(secretYAML), endpoint) {
		t.Fatal("webhook credentials were not written to secrets.yml")
	}
	merged, err := ReadMergedYAML(path)
	if err != nil {
		t.Fatalf("ReadMergedYAML() error = %v", err)
	}
	mergedDocument, err := parseConfigDocument(merged)
	if err != nil {
		t.Fatalf("parse merged config: %v", err)
	}
	moveCanonicalSectionsToServer(mergedDocument.Content[0])
	if yamlPathValue(mergedDocument.Content[0], "server.contact.admin.webhooks.discord_secret") == nil {
		t.Fatal("canonical webhook credential was not merged into the runtime key")
	}
	loaded, err := Load(path, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.Server.Contact.Admin.Webhooks["discord_secret"]; got != secret {
		t.Fatalf("reloaded webhook secret is empty, want generated value")
	}
	cfg.Server.Contact.Admin.Webhooks = nil
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	secretYAML, err = os.ReadFile(filepath.Join(filepath.Dir(path), "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretYAML), secret) || strings.Contains(string(secretYAML), endpoint) {
		t.Fatalf("removed webhook credentials remain in secrets.yml: %s", secretYAML)
	}
	loaded, err = Load(path, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Server.Contact.Admin.Webhooks) != 0 {
		t.Fatalf("reloaded removed webhook credentials = %#v", loaded.Server.Contact.Admin.Webhooks)
	}
}
