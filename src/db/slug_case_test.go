package db

import (
	"context"
	"errors"
	"testing"
)

func TestGetLinkByShortCodeHandlesLegacyCaseVariants(t *testing.T) {
	store := openTestDB(t)
	ctx := context.Background()
	if err := EnsureSchema(ctx, store); err != nil {
		t.Fatalf("EnsureSchema() error = %v", err)
	}
	ownerID, err := CreateOwner(ctx, store)
	if err != nil {
		t.Fatalf("CreateOwner() error = %v", err)
	}
	if _, err := store.ExecContext(ctx,
		`INSERT INTO links (short_code, destination_url, owner_id) VALUES (?, ?, ?)`,
		"AbC123", "https://example.com/legacy", ownerID); err != nil {
		t.Fatalf("insert legacy code: %v", err)
	}

	link, err := GetLinkByShortCode(ctx, store, "abc123")
	if err != nil {
		t.Fatalf("GetLinkByShortCode(lowercase) error = %v", err)
	}
	if link.ShortCode != "AbC123" {
		t.Errorf("ShortCode = %q, want stored legacy code AbC123", link.ShortCode)
	}
}

func TestGetLinkByShortCodeRejectsAmbiguousLegacyCaseVariants(t *testing.T) {
	store := openTestDB(t)
	ctx := context.Background()
	if err := EnsureSchema(ctx, store); err != nil {
		t.Fatalf("EnsureSchema() error = %v", err)
	}
	for _, code := range []string{"AbC123", "aBc123"} {
		ownerID, err := CreateOwner(ctx, store)
		if err != nil {
			t.Fatalf("CreateOwner() error = %v", err)
		}
		if _, err := store.ExecContext(ctx,
			`INSERT INTO links (short_code, destination_url, owner_id) VALUES (?, ?, ?)`,
			code, "https://example.com/"+code, ownerID); err != nil {
			t.Fatalf("insert legacy code %q: %v", code, err)
		}
	}

	if _, err := GetLinkByShortCode(ctx, store, "abc123"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetLinkByShortCode(ambiguous) error = %v, want ErrNotFound", err)
	}
	if _, err := GetLinkByShortCode(ctx, store, "AbC123"); err != nil {
		t.Errorf("GetLinkByShortCode(exact legacy code) error = %v, want nil", err)
	}
}
