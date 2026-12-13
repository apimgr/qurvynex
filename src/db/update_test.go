package db

import (
	"context"
	"testing"
	"time"
)

func TestUpdateCheckStateRoundTrip(t *testing.T) {
	sqlDB := openTestDB(t)
	ctx := context.Background()
	want := UpdateCheckState{
		Channel: "beta", CurrentVersion: "v1.2.3", LatestVersion: "20261213060000-beta",
		Available: true, CheckedAt: time.Date(2026, 12, 13, 10, 30, 42, 0, time.FixedZone("offset", -5*60*60)),
	}
	if err := SaveUpdateCheckState(ctx, sqlDB, want); err != nil {
		t.Fatal(err)
	}
	want.CheckedAt = want.CheckedAt.UTC().Truncate(time.Second)
	got, err := GetUpdateCheckState(ctx, sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	if *got != want {
		t.Fatalf("state = %#v, want %#v", *got, want)
	}
	want.LatestVersion = want.CurrentVersion
	want.Available = false
	want.CheckedAt = want.CheckedAt.Add(time.Minute)
	if err := SaveUpdateCheckState(ctx, sqlDB, want); err != nil {
		t.Fatal(err)
	}
	got, err = GetUpdateCheckState(ctx, sqlDB)
	if err != nil {
		t.Fatal(err)
	}
	if *got != want {
		t.Fatalf("upserted state = %#v, want %#v", *got, want)
	}
}
