package db

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCleanupExpiredTokens(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()

	past := time.Now().Add(-time.Hour)
	future := time.Now().Add(time.Hour)

	key := make([]byte, 32)
	ownerID, err := CreateOwner(ctx, sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	expiredRaw, expired, err := CreateLinkedToken(ctx, sqlDB, ownerID, "expired", &past, 25, key)
	if err != nil {
		t.Fatal(err)
	}
	activeRaw, active, err := CreateLinkedToken(ctx, sqlDB, ownerID, "active", &future, 25, key)
	if err != nil {
		t.Fatal(err)
	}
	_, noExpiry, err := CreateLinkedToken(ctx, sqlDB, ownerID, "no-expiry", nil, 25, key)
	if err != nil {
		t.Fatal(err)
	}

	removed, err := CleanupExpiredTokens(ctx, sqlDB)
	if err != nil {
		t.Fatalf("CleanupExpiredTokens() error = %v", err)
	}
	if removed != 0 {
		t.Errorf("removed = %d, want 0 because expired linked tokens remain listed", removed)
	}

	tokens, err := ListOwnerTokens(ctx, sqlDB, ownerID)
	if err != nil {
		t.Fatalf("ListActiveTokens() error = %v", err)
	}
	if len(tokens) != 3 {
		t.Fatalf("len(tokens) = %d, want 3", len(tokens))
	}
	if expired.Status() != "expired" || active.Status() != "active" || noExpiry.Status() != "active" {
		t.Errorf("unexpected statuses: expired=%q active=%q no-expiry=%q", expired.Status(), active.Status(), noExpiry.Status())
	}
	if _, err := LookupTokenByRaw(ctx, sqlDB, expiredRaw); err == nil {
		t.Error("expired token authenticated")
	}
	if _, err := LookupTokenByRaw(ctx, sqlDB, activeRaw); err != nil {
		t.Errorf("active token lookup error = %v", err)
	}

	removedAgain, err := CleanupExpiredTokens(ctx, sqlDB)
	if err != nil {
		t.Fatalf("CleanupExpiredTokens() second call error = %v", err)
	}
	if removedAgain != 0 {
		t.Errorf("removed on second call = %d, want 0", removedAgain)
	}
}

func TestMergeOwnersMovesResourcesAndPreservesTokens(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()
	key := make([]byte, 32)
	source, err := CreateOwner(ctx, sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	target, err := CreateOwner(ctx, sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	sourcePrimary, sourcePrimaryToken, err := CreatePrimaryToken(ctx, sqlDB, source, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := CreatePrimaryToken(ctx, sqlDB, target, key); err != nil {
		t.Fatal(err)
	}
	sourceLinked, _, err := CreateLinkedToken(ctx, sqlDB, source, "automation", nil, 25, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := CreateLinkedToken(ctx, sqlDB, target, "automation", nil, 25, key); err != nil {
		t.Fatal(err)
	}
	link, err := CreateLinkAutoCodeOwned(ctx, sqlDB, source, "https://example.com", nil)
	if err != nil {
		t.Fatal(err)
	}

	linksMoved, tokensMoved, prefixes, err := MergeOwners(ctx, sqlDB, source, target, 25)
	if err != nil {
		t.Fatalf("MergeOwners() error = %v", err)
	}
	if linksMoved != 1 || tokensMoved != 2 || len(prefixes) != 2 {
		t.Fatalf("MergeOwners() counts = links %d, tokens %d, prefixes %d; want 1, 2, 2", linksMoved, tokensMoved, len(prefixes))
	}
	if _, err := GetOwner(ctx, sqlDB, source); err == nil {
		t.Fatal("source owner still exists after merge")
	}
	mergedLink, err := GetLinkByID(ctx, sqlDB, link.ID)
	if err != nil || mergedLink.OwnerID != target {
		t.Fatalf("merged link owner = %q, err %v; want %q", mergedLink.OwnerID, err, target)
	}
	primary, err := LookupTokenByRaw(ctx, sqlDB, sourcePrimary)
	if err != nil || primary.OwnerID != target || primary.Kind != "linked" || primary.Scope != "read-write" || primary.ExpiresAt != nil || !strings.HasPrefix(primary.Name, "Linked from this browser (") {
		t.Fatalf("merged source primary = %#v, err %v", primary, err)
	}
	linked, err := LookupTokenByRaw(ctx, sqlDB, sourceLinked)
	if err != nil || linked.OwnerID != target || linked.Kind != "linked" || linked.Name != "automation (2)" {
		t.Fatalf("merged linked token = %#v, err %v; want renamed collision", linked, err)
	}
	if len(prefixes) == 0 || prefixes[0] == "" || sourcePrimaryToken.TokenPrefix == "" {
		t.Fatal("merge omitted token prefixes")
	}
}

func TestMergeOwnersLimitLeavesBothOwnersUntouched(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()
	key := make([]byte, 32)
	source, err := CreateOwner(ctx, sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	target, err := CreateOwner(ctx, sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := CreatePrimaryToken(ctx, sqlDB, source, key); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CreatePrimaryToken(ctx, sqlDB, target, key); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CreateLinkedToken(ctx, sqlDB, source, "source", nil, 25, key); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CreateLinkedToken(ctx, sqlDB, target, "target", nil, 25, key); err != nil {
		t.Fatal(err)
	}
	_, _, _, err = MergeOwners(ctx, sqlDB, source, target, 2)
	var limitErr *TokenMergeLimitError
	if !errors.As(err, &limitErr) || limitErr.Active != 3 || limitErr.Maximum != 2 {
		t.Fatalf("MergeOwners() error = %v; want active limit error (3 > 2)", err)
	}
	if _, err := GetOwner(ctx, sqlDB, source); err != nil {
		t.Errorf("source owner changed on rejected merge: %v", err)
	}
	if _, err := GetOwner(ctx, sqlDB, target); err != nil {
		t.Errorf("target owner changed on rejected merge: %v", err)
	}
	if tokens, err := ListOwnerTokens(ctx, sqlDB, source); err != nil || len(tokens) != 2 {
		t.Errorf("source tokens after rejected merge = %d, err %v; want 2", len(tokens), err)
	}
}

func TestPurgeIdleOwnersOnlyWithoutResources(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()
	idleOwner, err := CreateOwner(ctx, sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	linkedOwner, err := CreateOwner(ctx, sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CreateLinkAutoCodeOwned(ctx, sqlDB, linkedOwner, "https://example.com", nil); err != nil {
		t.Fatal(err)
	}
	old := time.Now().AddDate(0, 0, -30).Unix()
	if _, err := sqlDB.Exec(`UPDATE owners SET last_seen_at = ? WHERE id IN (?, ?)`, old, idleOwner, linkedOwner); err != nil {
		t.Fatal(err)
	}
	removed, err := PurgeIdleOwners(ctx, sqlDB, 14)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	if _, err := GetOwner(ctx, sqlDB, idleOwner); err == nil {
		t.Error("idle owner without resources still exists")
	}
	if _, err := GetOwner(ctx, sqlDB, linkedOwner); err != nil {
		t.Errorf("owner with a link was purged: %v", err)
	}
	removed, err = PurgeIdleOwners(ctx, sqlDB, 0)
	if err != nil || removed != 0 {
		t.Errorf("disabled purge = (%d, %v), want (0, nil)", removed, err)
	}
}

func TestSystemOwnerCannotBeDeletedOrPurged(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()
	if _, err := GetOwner(ctx, sqlDB, "system"); err != nil {
		t.Fatalf("system owner was not initialized: %v", err)
	}
	if _, _, err := DeleteOwner(ctx, sqlDB, "system"); err == nil {
		t.Fatal("DeleteOwner(system) succeeded")
	}
	target, err := CreateOwner(ctx, sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := MergeOwners(ctx, sqlDB, "system", target, 25); err == nil {
		t.Fatal("MergeOwners(system, target) succeeded")
	}
	old := time.Now().AddDate(0, 0, -30).Unix()
	if _, err := sqlDB.ExecContext(ctx, `UPDATE owners SET last_seen_at=? WHERE id='system'`, old); err != nil {
		t.Fatal(err)
	}
	if _, err := PurgeIdleOwners(ctx, sqlDB, 14); err != nil {
		t.Fatal(err)
	}
	if _, err := GetOwner(ctx, sqlDB, "system"); err != nil {
		t.Errorf("idle purge removed system owner: %v", err)
	}
}

func TestConsumeTokenViewNonceIsOneUse(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()
	expires := time.Now().Add(time.Minute).Unix()
	consumed, err := ConsumeTokenViewNonce(ctx, sqlDB, "nonce-one", expires)
	if err != nil || !consumed {
		t.Fatalf("first consume = %v, %v; want true, nil", consumed, err)
	}
	consumed, err = ConsumeTokenViewNonce(ctx, sqlDB, "nonce-one", expires)
	if err != nil || consumed {
		t.Fatalf("second consume = %v, %v; want false, nil", consumed, err)
	}
}
