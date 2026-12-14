package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/shortner/src/applog"
	"github.com/apimgr/shortner/src/config"
	"github.com/apimgr/shortner/src/db"
	"github.com/apimgr/shortner/src/paths"
)

func runTokenMaintenance(binaryName string, resolved paths.Paths, args []string) (exitCode int) {
	action := argAt(args, 0)
	if action != "list" && action != "revoke" {
		fmt.Fprintln(os.Stderr, cliTF("cli.token.action_invalid", map[string]string{"binary_name": binaryName}))
		return 2
	}
	if action == "revoke" && argAt(args, 1) == "" {
		fmt.Fprintln(os.Stderr, cliTF("cli.token.prefix_required", map[string]string{"binary_name": binaryName}))
		return 2
	}
	yes := false
	if action == "revoke" {
		if len(args) > 3 || (len(args) == 3 && args[2] != "--yes") {
			fmt.Fprintln(os.Stderr, cliTF("cli.token.action_invalid", map[string]string{"binary_name": binaryName}))
			return 2
		}
		yes = len(args) == 3
	} else if len(args) != 1 {
		fmt.Fprintln(os.Stderr, cliTF("cli.token.action_invalid", map[string]string{"binary_name": binaryName}))
		return 2
	}
	cfg, err := config.Load(resolved.ConfigFile, filepath.Join(resolved.DB, "server.db"))
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if err := authorizeMaintenance(binaryName, cfg.Server.Token); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 77
	}
	for _, warning := range config.Validate(cfg) {
		if location, ok := config.WarningLocation(cfg, warning); ok {
			fmt.Fprintln(os.Stderr, cliConfigWarning(binaryName, warning, location))
		} else {
			fmt.Fprintln(os.Stderr, cliConfigWarning(binaryName, warning))
		}
	}
	sqlDB, err := db.Open(cfg.Server.Database.ConnectionURL(), db.DefaultPool(), nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	defer func() {
		if err := sqlDB.Close(); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.token.close_database", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			exitCode = 1
		}
	}()
	ctx := context.Background()
	if action == "revoke" {
		token, err := db.GetTokenByPrefix(ctx, sqlDB, argAt(args, 1))
		if err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.token.find_failed", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
		if !yes {
			if token.Kind == "primary" {
				var tokenCount, resourceCount int
				if err := sqlDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_tokens WHERE owner_id=?`, token.OwnerID).Scan(&tokenCount); err != nil {
					fmt.Fprintln(os.Stderr, cliTF("cli.token.find_failed", map[string]string{"binary_name": binaryName, "error": err.Error()}))
					return 1
				}
				if err := sqlDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM links WHERE owner_id=?`, token.OwnerID).Scan(&resourceCount); err != nil {
					fmt.Fprintln(os.Stderr, cliTF("cli.token.find_failed", map[string]string{"binary_name": binaryName, "error": err.Error()}))
					return 1
				}
				fmt.Fprintln(os.Stderr, cliTF("cli.token.primary_delete_summary", map[string]string{"owner": token.OwnerID, "tokens": fmt.Sprint(tokenCount), "resources": fmt.Sprint(resourceCount)}))
				answer, err := promptLine(cliT("cli.prompt.owner_id_delete"))
				if err != nil || strings.TrimSpace(answer) != token.OwnerID {
					fmt.Fprintln(os.Stderr, cliT("cli.data.delete_cancelled"))
					return 1
				}
			} else {
				answer, err := promptLine(cliT("cli.prompt.token_prefix_revoke"))
				if err != nil || strings.TrimSpace(answer) != token.TokenPrefix {
					fmt.Fprintln(os.Stderr, cliT("cli.data.delete_cancelled"))
					return 1
				}
			}
		}
		audit, err := applog.NewAuditLogger(filepath.Join(resolved.Logs, config.AuditLogFilename(resolved.Config)))
		if err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.token.audit_open_failed", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
		defer func() {
			if err := audit.Close(); err != nil {
				fmt.Fprintln(os.Stderr, cliTF("cli.token.audit_close_failed", map[string]string{"binary_name": binaryName, "error": err.Error()}))
				exitCode = 1
			}
		}()
		if token.Kind == "primary" {
			resources, tokens, err := db.DeleteOwner(ctx, sqlDB, token.OwnerID)
			if err != nil {
				fmt.Fprintln(os.Stderr, cliTF("cli.token.revoke_failed", map[string]string{"binary_name": binaryName, "error": err.Error()}))
				return 1
			}
			if err := audit.Write(applog.Entry{Event: "token.revoked", Category: "token", Severity: applog.SeverityInfo, Target: &applog.Target{Type: "owner", ID: token.OwnerID}, Details: map[string]any{"owner_id": token.OwnerID, "token_prefix": token.TokenPrefix, "scope": "owner", "tokens_deleted": tokens, "resources_deleted": resources, "source": "cli"}, Result: applog.ResultSuccess}); err != nil {
				fmt.Fprintln(os.Stderr, cliTF("cli.token.audit_write_failed", map[string]string{"binary_name": binaryName, "error": err.Error()}))
				return 1
			}
		} else {
			if err := db.RevokeToken(ctx, sqlDB, argAt(args, 1), "operator"); err != nil {
				fmt.Fprintln(os.Stderr, cliTF("cli.token.revoke_failed", map[string]string{"binary_name": binaryName, "error": err.Error()}))
				return 1
			}
			if err := audit.Write(applog.Entry{Event: "token.revoked", Category: "token", Severity: applog.SeverityInfo, Target: &applog.Target{Type: "api_token", ID: token.TokenPrefix}, Details: map[string]any{"owner_id": token.OwnerID, "token_prefix": token.TokenPrefix, "scope": "linked", "source": "cli"}, Result: applog.ResultSuccess}); err != nil {
				fmt.Fprintln(os.Stderr, cliTF("cli.token.audit_write_failed", map[string]string{"binary_name": binaryName, "error": err.Error()}))
				return 1
			}
		}
		if _, err := fmt.Fprintln(os.Stdout, cliTF("cli.token.revoked", map[string]string{"prefix": argAt(args, 1)})); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.token.write_failed", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
		return 0
	}
	tokens, err := db.ListAllTokens(ctx, sqlDB)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.token.list_failed", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if _, err := fmt.Fprintln(os.Stdout, cliT("cli.token.list_header")); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.token.write_list_failed", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	for _, token := range tokens {
		name := token.Name
		if name == "" {
			name = "-"
		}
		if _, err := fmt.Fprintf(os.Stdout, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", token.TokenPrefix, token.Kind, token.OwnerID, name, token.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"), tokenLastUsed(token.LastUsedAt), token.Status()); err != nil {
			fmt.Fprintln(os.Stderr, cliTF("cli.token.write_list_failed", map[string]string{"binary_name": binaryName, "error": err.Error()}))
			return 1
		}
	}
	return 0
}

func tokenLastUsed(value *time.Time) string {
	if value == nil {
		return "-"
	}
	return value.Format("2006-01-02T15:04:05Z")
}
