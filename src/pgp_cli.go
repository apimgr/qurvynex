// --maintenance pgp handling. See AI.md PART 11 "GPG Keypair Management":
// one project-level OpenPGP keypair, managed only through the existing
// --maintenance dispatcher, authorized like every other sensitive
// operation (operator token OR root). There is deliberately no web UI and
// no admin API route for any of this.
package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/qurvynex/src/applog"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/db"
	"github.com/apimgr/qurvynex/src/paths"
	"github.com/apimgr/qurvynex/src/pgp"
)

// pgpExportInterval is the AI.md PART 11 rate limit on private-key
// exports: "rate-limited to 1 per hour per operator".
const pgpExportInterval = time.Hour

// pgpEnv is the resolved state every pgp action needs.
type pgpEnv struct {
	paths         paths.Paths
	cfg           *config.Config
	sqlDB         *db.Store
	store         *pgp.Store
	audit         *applog.AuditLogger
	installSecret string
}

// newPGPEnv loads configuration, opens the database, and resolves the
// installation_secret the private key is sealed under.
func newPGPEnv(p paths.Paths) (*pgpEnv, error) {
	cfg, err := config.Load(p.ConfigFile, filepath.Join(p.DB, "server.db"))
	if err != nil {
		return nil, err
	}

	sqlDB, err := db.Open(cfg.Server.Database.ConnectionURL(), db.DefaultPool(), nil)
	if err != nil {
		return nil, err
	}

	secret, err := db.EnsureSecret(context.Background(), sqlDB, db.SecretInstallation)
	if err != nil {
		return nil, errors.Join(err, sqlDB.Close())
	}

	env := &pgpEnv{
		paths:         p,
		cfg:           cfg,
		sqlDB:         sqlDB,
		store:         pgp.NewStore(p.Config),
		installSecret: secret,
	}
	if logger, err := applog.NewAuditLogger(filepath.Join(p.Logs, config.AuditLogFilename(p.Config))); err == nil {
		env.audit = logger
	}
	return env, nil
}

// close releases the database handle and audit log.
func (e *pgpEnv) close() {
	if e.audit != nil {
		_ = e.audit.Close()
	}
	if e.sqlDB != nil {
		_ = e.sqlDB.Close()
	}
}

// identityEmail resolves the address used in the keypair's user id, in the
// same order the security pages resolve the published security contact:
// the security.txt contact override, then the RFC 2142 security@ role
// mailbox, then security@{fqdn}.
func (e *pgpEnv) identityEmail() string {
	if c := strings.TrimSpace(e.cfg.Server.Contact.Security.Email); c != "" {
		return c
	}
	if host := pgpFallbackHost(e.cfg); host != "" {
		return "security@" + host
	}
	return ""
}

// pgpFallbackHost derives a hostname for the fallback security address
// from the configured base URL, falling back to the machine's own name.
func pgpFallbackHost(cfg *config.Config) string {
	if base := strings.TrimSpace(cfg.Server.BaseURL); base != "" {
		trimmed := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(base, "https://"), "http://"), "/")
		if idx := strings.IndexAny(trimmed, "/:"); idx > 0 {
			trimmed = trimmed[:idx]
		}
		if trimmed != "" {
			return trimmed
		}
	}
	host, err := os.Hostname()
	if err != nil {
		return ""
	}
	return host
}

// runPGP dispatches `--maintenance pgp ACTION [ARG]` and returns the
// process exit code.
func runPGP(binaryName string, p paths.Paths, args []string) int {
	action := argAt(args, 0)
	switch action {
	case "", "help", "--help", "-h":
		if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.pgp.help", map[string]string{"binary_name": binaryName}))); code != ExitOK {
			return code
		}
		return 0
	}

	env, err := newPGPEnv(p)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	defer env.close()

	switch action {
	case "generate":
		return pgpGenerate(binaryName, env)
	case "rotate":
		return pgpRotate(binaryName, env)
	case "publish":
		return pgpPublish(binaryName, env)
	case "export":
		return pgpExport(binaryName, env, argAt(args, 1), argAt(args, 2))
	case "import":
		return pgpImport(binaryName, env, argAt(args, 1))
	case "delete":
		return pgpDelete(binaryName, env)
	default:
		fmt.Fprintln(os.Stderr, cliTF("cli.pgp.unknown", map[string]string{"binary_name": binaryName, "action": action}))
		return 1
	}
}

// pgpGenerate implements `--maintenance pgp generate`.
func pgpGenerate(binaryName string, env *pgpEnv) int {
	if env.store.HasKeypair() {
		fmt.Fprintln(os.Stderr, cliTF("cli.pgp.exists", map[string]string{"path": env.store.PublicKeyPath()}))
		return 1
	}

	email := env.identityEmail()
	if email == "" {
		fmt.Fprintln(os.Stderr, cliT("cli.pgp.no_contact"))
		return 1
	}

	now := time.Now().UTC()
	if code := writeCommandOutput(fmt.Sprintln(cliT("cli.pgp.generating"))); code != ExitOK {
		return code
	}
	key, err := pgp.Generate(appName(env.cfg), email, now)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}

	if err := env.store.Write(key, env.installSecret); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}

	record := db.PGPKey{
		Fingerprint: key.Fingerprint,
		CreatedAt:   key.CreatedAt,
		ExpiresAt:   key.ExpiresAt,
	}
	if err := db.UpsertPGPKey(context.Background(), env.sqlDB, record); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}

	pgpAudit(env, "security.pgp_key_generated", applog.SeverityInfo, applog.ResultSuccess, key.Fingerprint, "", nil)
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.pgp.generated", map[string]string{
		"identity": pgp.Identity(appName(env.cfg), email), "fingerprint": key.Fingerprint,
		"expires": key.ExpiresAt.Format(time.RFC3339), "public_key": env.store.PublicKeyPath(),
		"private_key": env.store.PrivateKeyPath(),
	}))); code != ExitOK {
		return code
	}

	// AI.md PART 11: publication is "triggered automatically on
	// generate/rotate".
	if _, code := publishStored(env, key.Fingerprint); code != ExitOK {
		return code
	}
	return 0
}

// pgpRotate implements `--maintenance pgp rotate`.
func pgpRotate(binaryName string, env *pgpEnv) int {
	unlock, err := env.store.LockExclusive()
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	lockHeld := true
	defer func() {
		if lockHeld {
			unlock()
		}
	}()

	old, err := env.store.ReadPrivateKey(env.installSecret)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}

	email := env.identityEmail()
	if email == "" {
		fmt.Fprintln(os.Stderr, cliT("cli.pgp.no_contact"))
		return 1
	}

	now := time.Now().UTC()
	key, err := pgp.Generate(appName(env.cfg), email, now)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}

	// AI.md PART 11 "Rotate": the new public key is signed by the old key
	// so anyone holding the retired key can verify the replacement.
	if err := pgp.SignPublicKeyOf(key, old, now); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}

	if err := env.store.Retire(now); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if err := env.store.Write(key, env.installSecret); err != nil {
		if restoreErr := env.store.RestorePrevious(); restoreErr != nil {
			fmt.Fprintf(os.Stderr, "%s: %v (rollback failed: %v)\n", binaryName, err, restoreErr)
			return 1
		}
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}

	if err := db.RotateSecurityReportPGP(context.Background(), env.sqlDB, old, key); err != nil {
		if restoreErr := env.store.RestorePrevious(); restoreErr != nil {
			fmt.Fprintf(os.Stderr, "%s: %v (rollback failed: %v)\n", binaryName, err, restoreErr)
			return 1
		}
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	unlock()
	lockHeld = false

	pgpAudit(env, "security.pgp_key_rotated", applog.SeverityInfo, applog.ResultSuccess, key.Fingerprint,
		"", map[string]any{"previous_fingerprint": old.Fingerprint})
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.pgp.rotated", map[string]string{
		"previous": old.Fingerprint, "current": key.Fingerprint, "days": fmt.Sprint(pgp.PreviousKeyGraceDays),
	}))); code != ExitOK {
		return code
	}

	if _, code := publishStored(env, key.Fingerprint); code != ExitOK {
		return code
	}
	return 0
}

// pgpPublish implements `--maintenance pgp publish`.
func pgpPublish(binaryName string, env *pgpEnv) int {
	if !env.store.HasKeypair() {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": pgp.ErrNoKeypair.Error()}))
		return 1
	}
	key, err := env.store.ReadPrivateKey(env.installSecret)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	ok, code := publishStored(env, key.Fingerprint)
	if code != ExitOK {
		return code
	}
	if !ok {
		return 1
	}
	return 0
}

// publishStored submits the public key to every configured keyserver and
// records the outcome in both the on-disk state file and the DB row. It
// reports whether every submission succeeded.
func publishStored(env *pgpEnv, fingerprint string) (bool, int) {
	servers := env.cfg.Web.Security.Keyservers
	if len(servers) == 0 {
		if code := writeCommandOutput(fmt.Sprintln(cliT("cli.pgp.no_keyservers"))); code != ExitOK {
			return false, code
		}
		return true, 0
	}

	armored, err := env.store.ReadPublicKey()
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": "publish", "error": err.Error()}))
		return false, 0
	}
	state, err := env.store.LoadKeyserverState()
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": "publish", "error": err.Error()}))
		return false, 0
	}
	if state.Fingerprint == fingerprint {
		pending := make([]string, 0, len(servers))
		for _, server := range servers {
			if _, done := state.Published[server]; !done {
				pending = append(pending, server)
			}
		}
		servers = pending
	}
	if len(servers) == 0 {
		if code := writeCommandOutput(fmt.Sprintln(cliT("cli.pgp.already_published"))); code != ExitOK {
			return false, code
		}
		return true, 0
	}

	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.pgp.publishing", map[string]string{"fingerprint": fingerprint, "count": fmt.Sprint(len(servers))}))); code != ExitOK {
		return false, code
	}
	results := pgp.Publish(context.Background(), nil, servers, armored, time.Now)

	ok := true
	published := map[string]time.Time{}
	for _, res := range results {
		if res.OK() {
			published[res.Keyserver] = res.At.UTC()
			if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.pgp.published", map[string]string{"keyserver": res.Keyserver}))); code != ExitOK {
				return false, code
			}
			continue
		}
		ok = false
		fmt.Fprintln(os.Stderr, cliTF("cli.pgp.publish_failed", map[string]string{"keyserver": res.Keyserver, "attempts": fmt.Sprint(res.Attempts), "error": res.Err}))
	}

	if err := env.store.SaveKeyserverState(fingerprint, results); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": "publish", "error": err.Error()}))
		ok = false
	}

	if len(published) > 0 {
		if record, err := db.GetPGPKey(context.Background(), env.sqlDB, fingerprint); err == nil {
			if record.KeyserversPublished == nil {
				record.KeyserversPublished = map[string]time.Time{}
			}
			for server, at := range published {
				record.KeyserversPublished[server] = at
			}
			if err := db.UpsertPGPKey(context.Background(), env.sqlDB, *record); err != nil {
				fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": "publish", "error": err.Error()}))
				ok = false
			}
		}
	}

	result := applog.ResultSuccess
	if !ok {
		result = applog.ResultFailure
	}
	pgpAudit(env, "security.pgp_key_published", applog.SeverityInfo, result, fingerprint, "",
		map[string]any{"keyservers": len(servers), "published": len(published)})
	return ok, 0
}

// pgpExport implements `--maintenance pgp export {public|private} [PATH]`.
func pgpExport(binaryName string, env *pgpEnv, kind, path string) int {
	switch kind {
	case "public":
		return pgpExportPublic(binaryName, env, path)
	case "private":
		return pgpExportPrivate(binaryName, env, path)
	default:
		fmt.Fprintln(os.Stderr, cliTF("cli.pgp.export_kind", map[string]string{"binary_name": binaryName}))
		return 1
	}
}

// pgpExportPublic writes the public key to path, or to stdout when the
// path is omitted.
func pgpExportPublic(binaryName string, env *pgpEnv, path string) int {
	armored, err := env.store.ReadPublicKey()
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if path == "" {
		if code := writeCommandOutput(fmt.Sprint(armored)); code != ExitOK {
			return code
		}
		return 0
	}
	if err := os.WriteFile(path, []byte(armored), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.pgp.public_written", map[string]string{"path": path}))); code != ExitOK {
		return code
	}
	return 0
}

// pgpExportPrivate implements AI.md PART 11's sensitive-operation flow for
// the private key: operator authorization, a typed reason, an audit entry
// carrying the operator IP, a 0600 output file, and a one-per-hour limit.
func pgpExportPrivate(binaryName string, env *pgpEnv, path string) int {
	if path == "" {
		fmt.Fprintln(os.Stderr, cliTF("cli.pgp.private_path", map[string]string{"binary_name": binaryName}))
		return 1
	}

	operator := pgpOperator()
	last, err := pgpLastExport(env.store, operator)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if wait := pgpExportInterval - time.Since(last); !last.IsZero() && wait > 0 {
		fmt.Fprintln(os.Stderr, cliTF("cli.pgp.rate_limited", map[string]string{"binary_name": binaryName, "wait": wait.Round(time.Second).String()}))
		return 1
	}

	if code := authorizePGPSensitive(binaryName, env); code != 0 {
		return code
	}

	reason, err := promptText(cliT("cli.prompt.pgp_export_reason"))
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if reason == "" {
		fmt.Fprintln(os.Stderr, cliTF("cli.pgp.reason_required", map[string]string{"binary_name": binaryName}))
		return 1
	}

	key, err := env.store.ReadPrivateKey(env.installSecret)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	armored, err := key.ArmorPrivate()
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if err := os.WriteFile(path, []byte(armored), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}

	if err := pgpRecordExport(env.store, operator, time.Now().UTC()); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
	}

	pgpAudit(env, "security.private_key_exported", applog.SeverityCritical, applog.ResultSuccess,
		key.Fingerprint, reason, map[string]any{"operator": operator, "destination": path})
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.pgp.private_written", map[string]string{"path": path}))); code != ExitOK {
		return code
	}
	return 0
}

// pgpImport implements `--maintenance pgp import FILE`.
func pgpImport(binaryName string, env *pgpEnv, file string) int {
	if file == "" {
		fmt.Fprintln(os.Stderr, cliTF("cli.pgp.import_file", map[string]string{"binary_name": binaryName}))
		return 1
	}
	if code := authorizePGPSensitive(binaryName, env); code != 0 {
		return code
	}

	raw, err := os.ReadFile(file)
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	key, err := pgp.ParsePrivate(string(raw))
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}

	// AI.md PART 11 "Import private key": identity mismatch is a warning
	// the operator may override, never a hard failure — restoring an older
	// instance's key is a legitimate reason for the address to differ.
	expected := env.identityEmail()
	if actual := key.PrimaryEmail(); expected != "" && !strings.EqualFold(actual, expected) {
		fmt.Fprintln(os.Stderr, cliTF("cli.pgp.import_mismatch", map[string]string{"actual": actual, "expected": expected}))
		answer, err := promptText(cliT("cli.prompt.pgp_import_mismatch"))
		if err != nil || !isAffirmative(answer) {
			fmt.Fprintln(os.Stderr, cliT("cli.pgp.import_cancelled"))
			return 1
		}
	}

	if err := env.store.Write(key, env.installSecret); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	record := db.PGPKey{
		Fingerprint: key.Fingerprint,
		CreatedAt:   key.CreatedAt,
		ExpiresAt:   key.ExpiresAt,
	}
	if err := db.UpsertPGPKey(context.Background(), env.sqlDB, record); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}

	pgpAudit(env, "security.pgp_key_imported", applog.SeverityWarn, applog.ResultSuccess, key.Fingerprint,
		"", map[string]any{"source": file})
	if code := writeCommandOutput(fmt.Sprintln(cliTF("cli.pgp.imported", map[string]string{"fingerprint": key.Fingerprint, "expires": key.ExpiresAt.Format(time.RFC3339)}))); code != ExitOK {
		return code
	}
	return 0
}

// pgpDelete implements `--maintenance pgp delete`.
func pgpDelete(binaryName string, env *pgpEnv) int {
	if !env.store.HasKeypair() {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": pgp.ErrNoKeypair.Error()}))
		return 1
	}
	if code := authorizePGPSensitive(binaryName, env); code != 0 {
		return code
	}

	fingerprint := ""
	if key, err := env.store.ReadPrivateKey(env.installSecret); err == nil {
		fingerprint = key.Fingerprint
	}

	fmt.Fprintln(os.Stderr, cliT("cli.pgp.delete_warning"))
	answer, err := promptText(cliT("cli.prompt.delete_pgp_key"))
	if err != nil || answer != "DELETE" {
		fmt.Fprintln(os.Stderr, cliT("cli.pgp.delete_cancelled"))
		return 1
	}

	if err := env.store.Delete(); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if err := db.RevokeAllPGPKeys(context.Background(), env.sqlDB); err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}

	pgpAudit(env, "security.pgp_key_deleted", applog.SeverityCritical, applog.ResultSuccess, fingerprint, answer, nil)
	if code := writeCommandOutput(fmt.Sprintln(cliT("cli.pgp.deleted"))); code != ExitOK {
		return code
	}
	return 0
}

// authorizePGPSensitive applies the AI.md PART 11 authorization rule for
// keypair management — "authorized like other sensitive operations
// (server.token OR root)". Root proceeds directly; anyone else must retype
// the operator token.
func authorizePGPSensitive(binaryName string, env *pgpEnv) int {
	if paths.IsPrivileged() {
		return 0
	}
	if env.cfg.Server.Token == "" {
		fmt.Fprintln(os.Stderr, cliTF("cli.pgp.authorization_required", map[string]string{"binary_name": binaryName}))
		return 1
	}
	token, err := promptPassword(cliT("cli.prompt.operator_token"))
	if err != nil {
		fmt.Fprintln(os.Stderr, cliTF("cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()}))
		return 1
	}
	if subtle.ConstantTimeCompare([]byte(token), []byte(env.cfg.Server.Token)) != 1 {
		fmt.Fprintln(os.Stderr, cliT("cli.pgp.invalid_token"))
		return 1
	}
	return 0
}

// promptText reads one full line of input, so an operator can type a
// multi-word reason. promptLine's Fscanln stops at the first space, which
// would silently truncate the audited reason text.
var promptText = func(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// isAffirmative reports whether an answer means yes.
func isAffirmative(answer string) bool {
	answer = strings.TrimSpace(answer)
	if strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes") {
		return true
	}
	localized := map[string][]string{
		"es": {"s", "si", "sí"},
		"fr": {"o", "oui"},
		"de": {"j", "ja"},
		"it": {"s", "si", "sì"},
		"ar": {"نعم"},
		"zh": {"是"},
	}
	for _, candidate := range localized[cliLang] {
		if strings.EqualFold(answer, candidate) {
			return true
		}
	}
	return false
}

// pgpOperator identifies the operator for the export rate limit and the
// audit entry: the OS account running the command.
func pgpOperator() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	if name := os.Getenv("USER"); name != "" {
		return name
	}
	return "unknown"
}

// pgpOperatorIP is the operator's address for the audit entry. A CLI
// invocation has no HTTP peer, so an SSH session's client address is used
// when there is one and the loopback address otherwise — an honest record
// of where the command came from.
func pgpOperatorIP() string {
	for _, key := range []string{"SSH_CLIENT", "SSH_CONNECTION"} {
		if value := os.Getenv(key); value != "" {
			if host, _, err := net.SplitHostPort(strings.ReplaceAll(strings.Fields(value)[0], " ", "")); err == nil {
				return host
			}
			return strings.Fields(value)[0]
		}
	}
	return "127.0.0.1"
}

// pgpExportState is the persisted per-operator export history backing the
// one-per-hour limit.
type pgpExportState struct {
	Operators map[string]string `json:"operators"`
}

// pgpLastExport returns when operator last exported the private key.
func pgpLastExport(store *pgp.Store, operator string) (time.Time, error) {
	raw, err := os.ReadFile(filepath.Join(store.Dir, pgp.ExportStateName))
	if errors.Is(err, os.ErrNotExist) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	var state pgpExportState
	if err := json.Unmarshal(raw, &state); err != nil {
		return time.Time{}, nil
	}
	value, ok := state.Operators[operator]
	if !ok {
		return time.Time{}, nil
	}
	at, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, nil
	}
	return at, nil
}

// pgpRecordExport stamps operator's export time.
func pgpRecordExport(store *pgp.Store, operator string, at time.Time) error {
	state := pgpExportState{Operators: map[string]string{}}
	if raw, err := os.ReadFile(filepath.Join(store.Dir, pgp.ExportStateName)); err == nil {
		if err := json.Unmarshal(raw, &state); err != nil || state.Operators == nil {
			state.Operators = map[string]string{}
		}
	}
	state.Operators[operator] = at.UTC().Format(time.RFC3339)
	body, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(store.Dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(store.Dir, pgp.ExportStateName), append(body, '\n'), 0o600)
}

// pgpAudit writes one audit entry for a keypair operation. The fingerprint
// is public information (it is published in security.txt and on the
// keyservers), so it is safe as the audit target id.
func pgpAudit(env *pgpEnv, event string, severity applog.Severity, result applog.Result, fingerprint, reason string, details map[string]any) {
	if env.audit == nil {
		return
	}
	entry := applog.Entry{
		Event:    event,
		Category: "security",
		Severity: severity,
		Actor:    applog.Actor{Type: "operator", IP: pgpOperatorIP()},
		Details:  details,
		Reason:   reason,
		Result:   result,
	}
	if fingerprint != "" {
		entry.Target = &applog.Target{Type: "pgp_key", ID: fingerprint}
	}
	_ = env.audit.Write(entry)
}
