package scheduler

import (
	"testing"
	"time"
)

func TestNextScheduledUsesConfiguredTimezoneAndSteps(t *testing.T) {
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	from := time.Date(2026, 4, 2, 10, 1, 12, 0, loc)
	got := nextScheduled("*/5 * * * *", from, loc)
	want := time.Date(2026, 4, 2, 10, 5, 0, 0, loc)
	if !got.Equal(want) {
		t.Fatalf("nextScheduled() = %s, want %s", got, want)
	}
}

func TestNextScheduledInterval(t *testing.T) {
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	got := nextScheduled("@every 15m", from, time.UTC)
	if want := from.Add(15 * time.Minute); !got.Equal(want) {
		t.Fatalf("nextScheduled() = %s, want %s", got, want)
	}
}

func TestNextScheduledHandlesDaylightSavingTransitions(t *testing.T) {
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	t.Run("missing local time runs at first valid instant", func(t *testing.T) {
		from := time.Date(2026, 3, 8, 6, 59, 0, 0, time.UTC).In(loc)
		got := nextScheduled("30 2 * * *", from, loc)
		want := time.Date(2026, 3, 8, 7, 0, 0, 0, time.UTC)
		if !got.Equal(want) {
			t.Fatalf("nextScheduled() = %s, want %s", got, want)
		}
	})
	t.Run("repeated local time runs only at its first occurrence", func(t *testing.T) {
		from := time.Date(2026, 11, 1, 5, 31, 0, 0, time.UTC).In(loc)
		got := nextScheduled("30 1 * * *", from, loc)
		want := time.Date(2026, 11, 2, 6, 30, 0, 0, time.UTC)
		if !got.Equal(want) {
			t.Fatalf("nextScheduled() = %s, want %s", got, want)
		}
	})
	t.Run("startup during overlap does not schedule the second occurrence", func(t *testing.T) {
		from := time.Date(2026, 11, 1, 6, 10, 0, 0, time.UTC).In(loc)
		got := nextScheduled("30 1 * * *", from, loc)
		want := time.Date(2026, 11, 2, 6, 30, 0, 0, time.UTC)
		if !got.Equal(want) {
			t.Fatalf("nextScheduled() = %s, want %s", got, want)
		}
	})
}

func TestLogRotationUsesUTCIndependentOfSchedulerTimezone(t *testing.T) {
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	sched := &Scheduler{location: loc}
	if got := sched.locationFor("log_rotation"); got != time.UTC {
		t.Fatalf("locationFor(log_rotation) = %v, want UTC", got)
	}
	if got := sched.locationFor("backup_daily"); got != loc {
		t.Fatalf("locationFor(backup_daily) = %v, want configured timezone", got)
	}
	from := time.Date(2026, 1, 2, 18, 30, 0, 0, loc)
	got := nextScheduled("0 0 * * *", from, sched.locationFor("log_rotation"))
	want := time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)
	if !got.Equal(want) {
		t.Fatalf("next log rotation = %s, want %s", got, want)
	}
}
