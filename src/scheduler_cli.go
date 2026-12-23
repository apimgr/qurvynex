// --maintenance scheduler command handling. See AI.md PART 18 "CLI Commands": list,
// show <id>, run <id>, enable <id>, disable <id>, history <id>. This
// reuses the existing PART 8 flag-based subcommand pattern (see
// --maintenance/--service/--update) — no new bare CLI subcommand is added.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/scheduler"
)

// runSchedulerCLI dispatches --maintenance scheduler COMMAND [ID] against sched and
// returns the process exit code.
func runSchedulerCLI(binaryName string, sched *scheduler.Scheduler, cfg *config.Config, configPath, command, arg string) int {
	switch command {
	case "", "help", "--help", "-h":
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.scheduler.help", map[string]string{"binary_name": binaryName}))); code != ExitOK {
			return code
		}
		return 0
	}

	ctx := context.Background()

	switch command {
	case "list":
		return schedulerList(ctx, binaryName, sched)
	case "show":
		return schedulerShow(ctx, binaryName, sched, arg)
	case "run":
		return schedulerRun(ctx, binaryName, sched, arg)
	case "enable":
		return schedulerSetEnabled(ctx, binaryName, sched, cfg, configPath, arg, true)
	case "disable":
		return schedulerSetEnabled(ctx, binaryName, sched, cfg, configPath, arg, false)
	case "history":
		return schedulerHistory(ctx, binaryName, sched, arg)
	default:
		fmt.Fprintln(os.Stderr, cliTF("cli.scheduler.unknown", map[string]string{"binary_name": binaryName, "command": command}))
		return 1
	}
}

// statusIcon maps a scheduler_tasks.last_status value to the AI.md PART 18
// "Legend" glyph (success/failed/skipped/pending).
func statusIcon(status string) string {
	switch status {
	case "success":
		return "✓" // check mark
	case "failed":
		return "✗" // ballot x
	case "skipped":
		return "◐" // half circle
	default:
		return "○" // pending
	}
}

func formatTime(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

func schedulerList(ctx context.Context, binaryName string, sched *scheduler.Scheduler) int {
	tasks, err := sched.List(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if code := writeCommandOutput(fmt.Sprintf("%-20s %-16s %-20s %-20s %s\n", cliT("cli.scheduler.task"), cliT("cli.scheduler.schedule"), cliT("cli.scheduler.last_run"), cliT("cli.scheduler.next_run"), cliT("cli.scheduler.status"))); code != ExitOK {
		return code
	}
	for _, t := range tasks {
		if code := writeCommandOutput(fmt.Sprintf("%-20s %-16s %-20s %-20s %s %s\n",
			t.Name, t.Schedule, formatTime(t.LastRun), formatTime(t.NextRun),
			statusIcon(t.LastStatus), enabledLabel(t.Enabled))); code != ExitOK {
			return code
		}
	}
	return 0
}

func enabledLabel(enabled bool) string {
	if enabled {
		return cliT("cli.scheduler.enabled")
	}
	return cliT("cli.scheduler.disabled")
}

func schedulerShow(ctx context.Context, binaryName string, sched *scheduler.Scheduler, id string) int {
	if id == "" {
		fmt.Fprintln(os.Stderr, cliTF("cli.scheduler.id_required", map[string]string{"binary_name": binaryName, "command": "show"}))
		return 2
	}
	t, err := sched.Show(ctx, id)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if t == nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.scheduler.unknown_task", map[string]string{"binary_name": binaryName, "task_id": id}))
		return 1
	}
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.scheduler.task_detail", map[string]string{"name": t.Name, "id": t.ID}))); code != ExitOK {
		return code
	}
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.scheduler.status_detail", map[string]string{"status": statusIcon(t.LastStatus), "enabled": enabledLabel(t.Enabled)}))); code != ExitOK {
		return code
	}
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.scheduler.schedule_detail", map[string]string{"schedule": t.Schedule}))); code != ExitOK {
		return code
	}
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.scheduler.last_run_detail", map[string]string{"time": formatTime(t.LastRun)}))); code != ExitOK {
		return code
	}
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.scheduler.next_run_detail", map[string]string{"time": formatTime(t.NextRun)}))); code != ExitOK {
		return code
	}
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.scheduler.run_count", map[string]string{"success": fmt.Sprint(t.RunCount), "failed": fmt.Sprint(t.FailCount)}))); code != ExitOK {
		return code
	}
	if t.LastError != "" {
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.scheduler.last_error", map[string]string{"error": t.LastError}))); code != ExitOK {
			return code
		}
	}

	history, err := sched.History(ctx, id, 5)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if len(history) > 0 {
		if code := writeCommandOutput(fmt.Sprintln("\n" + cliT("cli.scheduler.recent_history") + ":")); code != ExitOK {
			return code
		}
		for _, h := range history {
			if code := writeCommandOutput(fmt.Sprintf("  %s  %s  %s\n", formatTime(&h.StartedAt), statusIcon(h.Status), h.Error)); code != ExitOK {
				return code
			}
		}
	}
	return 0
}

func schedulerRun(ctx context.Context, binaryName string, sched *scheduler.Scheduler, id string) int {
	if id == "" {
		fmt.Fprintln(os.Stderr, cliTF("cli.scheduler.id_required", map[string]string{"binary_name": binaryName, "command": "run"}))
		return 2
	}
	if err := sched.RunNow(ctx, id); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.scheduler.run_failed", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.scheduler.run_done", map[string]string{"binary_name": binaryName, "task_id": id}))); code != ExitOK {
		return code
	}
	return 0
}

func schedulerSetEnabled(ctx context.Context, binaryName string, sched *scheduler.Scheduler, cfg *config.Config, configPath, id string, enabled bool) int {
	if id == "" {
		fmt.Fprintln(os.Stderr, cliTF("cli.scheduler.id_required", map[string]string{"binary_name": binaryName, "command": "enable/disable"}))
		return 2
	}
	if cfg == nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": "scheduler configuration is unavailable"}))
		return 1
	}
	setting, ok := cfg.Server.Scheduler.Tasks[id]
	if !ok {
		fmt.Fprintln(os.Stderr, cliTF("cli.scheduler.unknown_task", map[string]string{"binary_name": binaryName, "task_id": id}))
		return 1
	}
	if err := sched.SetEnabled(ctx, id, enabled); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	previous := setting.Enabled
	setting.Enabled = enabled
	cfg.Server.Scheduler.Tasks[id] = setting
	if err := config.Save(configPath, cfg); err != nil {
		setting.Enabled = previous
		cfg.Server.Scheduler.Tasks[id] = setting
		if rollbackErr := sched.SetEnabled(ctx, id, previous); rollbackErr != nil {
			err = fmt.Errorf("%w; restoring scheduler state: %v", err, rollbackErr)
		}
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	key := "cli.scheduler.enabled_task"
	if !enabled {
		key = "cli.scheduler.disabled_task"
	}
	if code := writeCommandOutput(fmt.Sprintln(cliTF(key, map[string]string{"binary_name": binaryName, "task_id": id}))); code != ExitOK {
		return code
	}
	return 0
}

func schedulerHistory(ctx context.Context, binaryName string, sched *scheduler.Scheduler, id string) int {
	if id == "" {
		fmt.Fprintln(os.Stderr, cliTF("cli.scheduler.id_required", map[string]string{"binary_name": binaryName, "command": "history"}))
		return 2
	}
	history, err := sched.History(ctx, id, 20)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if len(history) == 0 {
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.scheduler.no_history", map[string]string{"binary_name": binaryName, "task_id": id}))); code != ExitOK {
			return code
		}
		return 0
	}
	if code := writeCommandOutput(fmt.Sprintf("%-20s %-10s %-12s %s\n", cliT("cli.scheduler.started"), cliT("cli.scheduler.status"), cliT("cli.scheduler.duration"), cliT("cli.scheduler.error"))); code != ExitOK {
		return code
	}
	for _, h := range history {
		duration := "-"
		if h.FinishedAt != nil {
			duration = h.FinishedAt.Sub(h.StartedAt).String()
		}
		if code := writeCommandOutput(fmt.Sprintf("%-20s %-10s %-12s %s\n", formatTime(&h.StartedAt), h.Status, duration, h.Error)); code != ExitOK {
			return code
		}
	}
	return 0
}
