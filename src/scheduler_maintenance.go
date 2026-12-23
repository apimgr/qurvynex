package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/db"
	"github.com/apimgr/qurvynex/src/paths"
)

func runSchedulerHistoryMaintenance(binaryName string, p paths.Paths, taskID string) (exitCode int) {
	cfg, err := config.Load(p.ConfigFile, filepath.Join(p.DB, "server.db"))
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if err := authorizeMaintenance(binaryName, cfg.Server.Token); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if _, err := os.Stat(p.DB); err != nil {
		if os.IsNotExist(err) {
			if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.scheduler.no_history", map[string]string{"binary_name": binaryName, "task_id": taskID}))); code != ExitOK {
				return code
			}
			return 0
		}
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	sqlDB, err := db.Open(cfg.Server.Database.ConnectionURL(), db.DefaultPool(), nil, cfg.Server.Database.Token)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	defer func() {
		if err := sqlDB.Close(); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			exitCode = 1
		}
	}()
	history, err := db.SchedulerHistory(context.Background(), sqlDB, taskID, 20)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if len(history) == 0 {
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.scheduler.no_history", map[string]string{"binary_name": binaryName, "task_id": taskID}))); code != ExitOK {
			return code
		}
		return 0
	}
	if code := writeCommandOutput(fmt.Sprintf("%-20s %-10s %-12s %s\n", cliT("cli.scheduler.started"), cliT("cli.scheduler.status"), cliT("cli.scheduler.duration"), cliT("cli.scheduler.error"))); code != ExitOK {
		return code
	}
	for _, entry := range history {
		duration := "-"
		if entry.FinishedAt != nil {
			duration = entry.FinishedAt.Sub(entry.StartedAt).String()
		}
		if code := writeCommandOutput(fmt.Sprintf("%-20s %-10s %-12s %s\n", formatTime(&entry.StartedAt), entry.Status, duration, entry.Error)); code != ExitOK {
			return code
		}
	}
	return 0
}
