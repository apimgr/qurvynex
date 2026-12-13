package scheduler

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/shortner/src/applog"
)

func TestInvokeWithRetryUsesExponentialAttempts(t *testing.T) {
	sched := &Scheduler{}
	attempts := 0
	task := &TaskDef{RetryOnFail: true, RetryDelay: time.Nanosecond, Run: func(context.Context) error {
		attempts++
		if attempts < 4 {
			return errors.New("temporary failure")
		}
		return nil
	}}
	if err := sched.invokeWithRetry(context.Background(), task); err != nil {
		t.Fatalf("invokeWithRetry() error = %v", err)
	}
	if attempts != 4 {
		t.Fatalf("attempts = %d, want 4", attempts)
	}
}

func TestRunNowRecoversTaskPanicAndRecordsFailure(t *testing.T) {
	sqlDB := openTestDB(t)
	sched, err := New(sqlDB, testLogger(t), "UTC", "1h")
	if err != nil {
		t.Fatal(err)
	}
	if err := sched.Register(context.Background(), TaskDef{
		ID: "panic_task", Name: "Panic Task", Schedule: "@daily", Enabled: true,
		Run: func(context.Context) error { panic("test panic") },
	}); err != nil {
		t.Fatal(err)
	}
	if err := sched.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := sched.Stop(); err != nil {
			t.Errorf("Scheduler.Stop() error = %v", err)
		}
	})
	if err := sched.RunNow(context.Background(), "panic_task"); err == nil {
		t.Fatal("RunNow() returned nil for panicking task")
	}
	row, err := sched.Show(context.Background(), "panic_task")
	if err != nil {
		t.Fatal(err)
	}
	if row.LastStatus != "failed" || row.FailCount != 1 {
		t.Fatalf("task state = status %q, failures %d; want failed/1", row.LastStatus, row.FailCount)
	}
	if row.LastError == "" {
		t.Fatal("task failure has no error detail")
	}
}

func TestRunNowWritesTaskExecutionAuditEntry(t *testing.T) {
	sqlDB := openTestDB(t)
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	audit, err := applog.NewAuditLogger(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if audit != nil {
			if err := audit.Close(); err != nil {
				t.Errorf("close audit logger: %v", err)
			}
		}
	}()
	sched, err := New(sqlDB, testLogger(t), "UTC", "1h")
	if err != nil {
		t.Fatal(err)
	}
	sched.SetAuditLog(audit)
	if err := sched.Register(context.Background(), TaskDef{
		ID: "audited_task", Name: "Audited Task", Schedule: "@daily", Enabled: true,
		Run: func(context.Context) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	if err := sched.RunNow(context.Background(), "audited_task"); err != nil {
		t.Fatalf("RunNow() error = %v", err)
	}
	if err := audit.Close(); err != nil {
		t.Fatal(err)
	}
	audit = nil
	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{`"event":"scheduler.task_run"`, `"task_id":"audited_task"`, `"status":"success"`} {
		if !strings.Contains(string(data), expected) {
			t.Errorf("audit log missing %s: %s", expected, data)
		}
	}
}
