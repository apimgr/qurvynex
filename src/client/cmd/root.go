// Package cmd implements the qurvynex-cli command line, its flag parsing,
// display-mode detection, and every project command. See AI.md PART 32.
package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/apimgr/qurvynex/src/applog"
	"github.com/apimgr/qurvynex/src/client/api"
	clientbanner "github.com/apimgr/qurvynex/src/client/banner"
	clientconfig "github.com/apimgr/qurvynex/src/client/config"
	"github.com/apimgr/qurvynex/src/client/paths"
	"github.com/apimgr/qurvynex/src/client/setup"
	"github.com/apimgr/qurvynex/src/client/tui"
	commonbanner "github.com/apimgr/qurvynex/src/common/banner"
	"github.com/apimgr/qurvynex/src/common/color"
	"github.com/apimgr/qurvynex/src/common/display"
	"github.com/apimgr/qurvynex/src/common/i18n"
	"github.com/apimgr/qurvynex/src/common/version"
)

// ProjectName is the compiled project name. AI.md PART 32 requires internal
// identifiers (User-Agent, config paths) to use this constant and never the
// possibly-renamed binary basename.
const ProjectName = "qurvynex"

// InternalOrg and InternalName are the frozen on-disk identifiers from
// IDEA.md "## Project variables".
const (
	InternalOrg  = "apimgr"
	InternalName = "qurvynex"
)

var errNoServerConfigured = errors.New("no server configured")

// Exit codes from AI.md PART 32 "Exit Codes".
const (
	ExitOK           = 0
	ExitError        = 1
	ExitUsage        = 2
	ExitInvalidData  = 65
	ExitNotFound     = 66
	ExitConnection   = 69
	ExitIOError      = 74
	ExitTempFailure  = 75
	ExitAuth         = 77
	ExitConfig       = 78
	defaultAPIPrefix = "v1"
)

// IO bundles the streams a run reads from and writes to, so every command is
// testable without touching the process streams.
type IO struct {
	In  io.Reader
	Out io.Writer
	Err io.Writer
}

// runner carries everything a command needs.
type runner struct {
	io            IO
	binaryName    string
	lang          string
	flags         Flags
	cfg           clientconfig.Config
	paths         paths.Paths
	client        *api.Client
	persisted     clientconfig.Config
	savedServer   string
	triedServers  []string
	tokenSupplied bool
	printer       *Printer
	logger        *applog.Logger
	debug         bool
}

// Run executes the client with the given argv (excluding the program name)
// and returns the process exit code.
func Run(args []string, streams IO, binaryName string) int {
	flags, err := ParseFlags(args)
	if err != nil {
		if _, err := fmt.Fprintln(streams.Err, i18n.TranslateFormat(i18n.CLILanguage("", ""), "cli.error_detail", map[string]string{"binary_name": binaryName, "error": err.Error()})); err != nil {
			return ExitIOError
		}
		if _, err := fmt.Fprintln(streams.Err, i18n.TranslateFormat(i18n.CLILanguage("", ""), "cli.run_help", map[string]string{"project_name": binaryName})); err != nil {
			return ExitIOError
		}
		return ExitUsage
	}

	// --help and --version are answered before any config, network, or TUI
	// work, and never escalate privileges.
	lang := i18n.CLILanguage(flags.Lang, "")
	if flags.Help {
		if err := printHelp(streams.Out, binaryName, lang); err != nil {
			return outputWriteFailure(streams.Err, err)
		}
		return ExitOK
	}
	if flags.Version {
		if err := printVersion(streams.Out, binaryName, lang); err != nil {
			return outputWriteFailure(streams.Err, err)
		}
		serverURLs, configWarning := versionServerURLs(flags)
		if configWarning != "" {
			if _, err := fmt.Fprintln(streams.Err, binaryName+": "+i18n.Translate(lang, "client.config_permission_warning")); err != nil {
				return ExitIOError
			}
		}
		for _, serverURL := range serverURLs {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			client := api.New(api.Options{BaseURL: serverURL, APIVersion: defaultAPIPrefix, UserAgent: UserAgent(), Language: i18n.CLILanguage(flags.Lang, ""), Timeout: time.Second})
			server, err := client.Autodiscover(ctx)
			cancel()
			if err == nil && server.Name == ProjectName && server.Version != "" {
				if err := printVersionServer(streams.Out, streams.Err, lang, serverURL, server.Version); err != nil {
				return outputWriteFailure(streams.Err, err)
				}
				break
			}
		}
		return ExitOK
	}
	if flags.ShellSet {
		command, shellArg := shellArgs(flags)
		return runShell(streams.Out, streams.Err, binaryName, command, shellArg, lang)
	}

	r := &runner{io: streams, binaryName: binaryName, flags: flags, lang: lang}
	if code := r.loadConfig(); code != ExitOK {
		return code
	}
	code := r.dispatch()
	if r.logger != nil {
		_ = r.logger.Close()
	}
	if err := r.printer.outputError(); err != nil {
		return outputWriteFailure(r.io.Err, err)
	}
	if err := r.printer.errorWriteError(); err != nil {
		return ExitIOError
	}
	return code
}

func outputWriteFailure(errOut io.Writer, err error) int {
	_, _ = fmt.Fprintf(errOut, "Error: cannot write to standard output: %v\n", err)
	return ExitIOError
}

func versionServerURLs(flags Flags) ([]string, string) {
	var candidates []string
	if flags.Server != "" {
		candidates = append(candidates, strings.TrimSpace(flags.Server))
	}
	if value := strings.TrimSpace(os.Getenv(clientconfig.EnvPrefix + "_SERVER_PRIMARY")); value != "" {
		candidates = append(candidates, value)
	}
	if value := domainServerURL(os.Getenv("DOMAIN"), os.Getenv("PORT")); value != "" {
		candidates = append(candidates, value)
	}
	p := paths.Resolve(InternalOrg, InternalName, flags.Config)
	warning := ""
	if _, err := os.Stat(p.ConfigFile); err == nil {
		var checkErr error
		warning, checkErr = clientconfig.CheckSelectedFile(p.ConfigFile)
		if checkErr == nil {
			cfg, loadErr := clientconfig.Load(p.ConfigFile)
			if loadErr == nil && strings.TrimSpace(cfg.Server.Primary) != "" {
				candidates = append(candidates, strings.TrimSpace(cfg.Server.Primary))
			}
		}
	}
	if value := strings.TrimSpace(version.OfficialSite); value != "" {
		candidates = append(candidates, value)
	}
	return candidates, warning
}

// shellArgs splits `--shell CMD [SHELL]` into its command and optional shell
// name. The shell name arrives as the first positional argument.
func shellArgs(flags Flags) (command, shellArg string) {
	command = flags.Shell
	if len(flags.Args) > 0 {
		shellArg = flags.Args[0]
	}
	return command, shellArg
}

// loadConfig resolves paths, loads cli.yml, applies environment and flag
// overrides, and builds the API client and printer.
func (r *runner) loadConfig() int {
	p := paths.Resolve(InternalOrg, InternalName, r.flags.Config)
	if err := p.EnsureDirs(); err != nil {
		if _, err := fmt.Fprintln(r.io.Err, i18n.TranslateFormat(r.lang, "cli.error_detail", map[string]string{"binary_name": r.binaryName, "error": err.Error()})); err != nil {
			return ExitError
		}
		return ExitConfig
	}
	_, statErr := os.Stat(p.ConfigFile)
	if os.IsNotExist(statErr) && !p.IsConfigPath(p.ConfigFile) {
		if _, writeErr := fmt.Fprintln(r.io.Err, i18n.TranslateFormat(r.lang, "cli.error_detail", map[string]string{"binary_name": r.binaryName, "error": "selected config file does not exist outside the config directory"})); writeErr != nil {
			return ExitError
		}
		return ExitConfig
	}
	if statErr == nil {
		if r.flags.Config == "" && p.IsConfigPath(p.ConfigFile) {
			if permissionErr := paths.SecureFile(p.ConfigFile); permissionErr != nil {
				if _, writeErr := fmt.Fprintln(r.io.Err, i18n.TranslateFormat(r.lang, "cli.error_detail", map[string]string{"binary_name": r.binaryName, "error": permissionErr.Error()})); writeErr != nil {
					return ExitError
				}
				return ExitConfig
			}
		}
		warning, checkErr := clientconfig.CheckSelectedFile(p.ConfigFile)
		if checkErr != nil {
			if _, writeErr := fmt.Fprintln(r.io.Err, i18n.TranslateFormat(r.lang, "cli.error_detail", map[string]string{"binary_name": r.binaryName, "error": checkErr.Error()})); writeErr != nil {
				return ExitError
			}
			return ExitConfig
		}
		if warning != "" {
			if _, writeErr := fmt.Fprintln(r.io.Err, r.binaryName+": "+i18n.Translate(r.lang, "client.config_permission_warning")); writeErr != nil {
				return ExitError
			}
		}
	} else if statErr != nil && !os.IsNotExist(statErr) {
		if _, writeErr := fmt.Fprintln(r.io.Err, i18n.TranslateFormat(r.lang, "cli.error_detail", map[string]string{"binary_name": r.binaryName, "error": statErr.Error()})); writeErr != nil {
			return ExitError
		}
		return ExitConfig
	}

	cfg, err := clientconfig.Load(p.ConfigFile)
	if err != nil {
		if _, err := fmt.Fprintln(r.io.Err, i18n.TranslateFormat(r.lang, "cli.error_detail", map[string]string{"binary_name": r.binaryName, "error": err.Error()})); err != nil {
			return ExitError
		}
		return ExitConfig
	}
	cfg.SetPath(p.ConfigFile)
	persistedCfg := cfg
	r.persisted = persistedCfg
	r.savedServer = persistedCfg.Server.Primary

	// A missing cli.yml is written on first run so the client works with
	// zero configuration, per AI.md PART 32.
	if _, statErr := os.Stat(p.ConfigFile); os.IsNotExist(statErr) {
		if saveErr := cfg.Save(); saveErr != nil {
			if _, err := fmt.Fprintln(r.io.Err, i18n.TranslateFormat(r.lang, "cli.error_detail", map[string]string{"binary_name": r.binaryName, "error": saveErr.Error()})); err != nil {
				return ExitError
			}
			return ExitConfig
		}
	}

	cfg.ApplyEnv()
	configuredColor := cfg.Output.Color

	persist := false
	if r.flags.Token != "" {
		if !clientconfig.ValidateToken(r.flags.Token) {
			if _, err := fmt.Fprintln(r.io.Err, i18n.TranslateFormat(r.lang, "client.invalid_token_flag", map[string]string{"binary": r.binaryName})); err != nil {
				return ExitError
			}
		} else {
			cfg.Auth.Token = r.flags.Token
			r.tokenSupplied = true
		}
	}
	if r.flags.TokenFile != "" {
		cfg.Auth.TokenFile = r.flags.TokenFile
	}
	r.tokenSupplied = (r.flags.Token != "" && clientconfig.ValidateToken(r.flags.Token)) ||
		os.Getenv(clientconfig.EnvPrefix+"_TOKEN") != "" || os.Getenv("TOKEN") != "" ||
		(r.flags.TokenFile != "" && cfg.Auth.Token == "" && cfg.ResolveToken() != "")
	if r.flags.Output != "" {
		if !clientconfig.ValidateOutputFormat(r.flags.Output) {
			if _, err := fmt.Fprintln(r.io.Err, i18n.TranslateFormat(r.lang, "client.invalid_output_flag", map[string]string{"binary": r.binaryName, "value": r.flags.Output})); err != nil {
				return ExitError
			}
			return ExitUsage
		}
		cfg.Output.Format = strings.ToLower(r.flags.Output)
	}
	if r.flags.Quiet {
		cfg.Output.Quiet = true
	}
	if r.flags.Verbose {
		cfg.Output.Verbose = true
	}
	if r.flags.Debug {
		cfg.Debug = true
	}
	if r.flags.Color != "" {
		cfg.Output.Color = strings.ToLower(r.flags.Color)
	}

	if persist && p.IsConfigPath(persistedCfg.Path()) {
		if err := persistedCfg.Save(); err != nil {
			if _, err := fmt.Fprintln(r.io.Err, i18n.TranslateFormat(r.lang, "cli.error_detail", map[string]string{"binary_name": r.binaryName, "error": err.Error()})); err != nil {
				return ExitError
			}
		}
	}

	colorPreference, err := color.ParseFlag(configuredColor)
	if err != nil {
		if _, err := fmt.Fprintln(r.io.Err, i18n.TranslateFormat(r.lang, "cli.error_detail", map[string]string{"binary_name": r.binaryName, "error": err.Error()})); err != nil {
			return ExitError
		}
		return ExitUsage
	}
	color.SetColorOverride(colorPreference)
	forceColor, err := color.ParseFlag(r.flags.Color)
	if err != nil {
		if _, err := fmt.Fprintln(r.io.Err, i18n.TranslateFormat(r.lang, "cli.error_detail", map[string]string{"binary_name": r.binaryName, "error": err.Error()})); err != nil {
			return ExitError
		}
		return ExitUsage
	}

	r.cfg = cfg
	color.SetEmojiOverride(cfg.Output.Emoji)
	r.paths = p
	if err := r.initLogger(cfg, p); err != nil {
		if _, writeErr := fmt.Fprintln(r.io.Err, i18n.TranslateFormat(r.lang, "cli.error_detail", map[string]string{"binary_name": r.binaryName, "error": err.Error()})); writeErr != nil {
			return ExitError
		}
		return ExitConfig
	}
	r.debug = cfg.Debug
	r.lang = i18n.CLILanguage(r.flags.Lang, cfg.Defaults.Lang)
	r.printer = NewPrinter(r.io.Out, r.io.Err, cfg.Output.Format, color.Enabled(forceColor), cfg.Output.Quiet)
	r.printer.SetLanguage(r.lang)
	r.client = api.New(api.Options{
		BaseURL:    cfg.Server.Primary,
		APIVersion: cfg.Server.APIVersion,
		UserAgent:  UserAgent(),
		Token:      cfg.ResolveToken(),
		Language:   r.lang,
		Timeout:    parseDuration(cfg.Server.Timeout, 30*time.Second),
		Retry:      cfg.Server.Retry,
		RetryDelay: parseDuration(cfg.Server.RetryDelay, time.Second),
	})
	return ExitOK
}

func (r *runner) initLogger(cfg clientconfig.Config, p paths.Paths) error {
	path := p.LogFile
	selectedCustom := false
	if strings.TrimSpace(cfg.Logging.File) != "" {
		selected := strings.TrimSpace(cfg.Logging.File)
		if !filepath.IsAbs(selected) {
			if err := r.warnLoggingPath(); err != nil {
				return err
			}
		} else if info, err := os.Stat(filepath.Dir(selected)); err != nil || !info.IsDir() {
			if err := r.warnLoggingPath(); err != nil {
				return err
			}
		} else {
			probe, probeErr := os.OpenFile(selected, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
			if probeErr != nil {
				if err := r.warnLoggingPath(); err != nil {
					return err
				}
			} else {
				path = selected
				selectedCustom = true
				if closeErr := probe.Close(); closeErr != nil {
					return closeErr
				}
			}
		}
	}

	level := applog.LevelWarn
	switch strings.ToLower(strings.TrimSpace(cfg.Logging.Level)) {
	case "debug":
		level = applog.LevelDebug
	case "info":
		level = applog.LevelInfo
	case "error":
		level = applog.LevelError
	}
	logger, err := applog.OpenWithMode(path, level, 0o600)
	if err != nil && path != p.LogFile {
		if warningErr := r.warnLoggingPath(); warningErr != nil {
			return warningErr
		}
		path = p.LogFile
		selectedCustom = false
		logger, err = applog.OpenWithMode(path, level, 0o600)
	}
	if err != nil {
		return err
	}
	if path == p.LogFile && !selectedCustom {
		if err := paths.SecureFile(path); err != nil {
			_ = logger.Close()
			return err
		}
	}
	if err := logger.SetRotationPolicy(cfg.Logging.Rotate, cfg.Logging.Keep, false); err != nil {
		_ = logger.Close()
		return err
	}
	if err := logger.RotateIfDue(time.Now().UTC()); err != nil {
		_ = logger.Close()
		return err
	}
	r.logger = logger
	if err := logger.WriteLine(applog.LevelInfo, time.Now().UTC().Format(time.RFC3339)+" INFO CLI started\n"); err != nil {
		_ = logger.Close()
		r.logger = nil
		return err
	}
	return nil
}

func (r *runner) warnLoggingPath() error {
	_, err := fmt.Fprintln(r.io.Err, r.binaryName+": "+i18n.Translate(r.lang, "client.logging_path_warning"))
	return err
}

// UserAgent returns the client's User-Agent. It is always built from the
// compiled project name, never from the binary basename.
func UserAgent() string {
	return fmt.Sprintf("%s-cli/%s", ProjectName, version.Version)
}

// parseDuration parses a config duration, falling back to a default.
func parseDuration(value string, fallback time.Duration) time.Duration {
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}

// dispatch routes to the selected command, the setup wizard, or the TUI.
func (r *runner) dispatch() int {
	ctx := context.Background()
	command, args := splitCommand(r.flags.Args)
	if r.flags.UpdateSet {
		if code := r.resolveServer(ctx, command); code != ExitOK {
			return code
		}
		if code := r.persistSuppliedToken(ctx); code != ExitOK {
			return code
		}
		return r.runUpdate(ctx)
	}
	if command != "help" {
		if code := r.resolveServer(ctx, command); code != ExitOK {
			return code
		}
		if code := r.persistSuppliedToken(ctx); code != ExitOK {
			return code
		}
	}

	// AI.md PART 32 step 2: every start checks the server's published client
	// versions, so an outdated client is told to upgrade and one below
	// cli_min_version stops before it makes any further request.
	if command != "help" && clientconfig.ValidateServerURL(r.client.BaseURL()) && !r.updateGate(ctx) {
		return ExitError
	}

	if command == "" {
		return r.runInteractive(ctx)
	}

	switch command {
	case "setup":
		return r.runSetup(ctx)
	case "shorten", "create", "new", "add":
		return r.runShorten(ctx, args)
	case "get", "info", "show":
		return r.runGet(ctx, args)
	case "list", "ls":
		return r.runList(ctx)
	case "update", "edit":
		return r.runUpdateLink(ctx, args)
	case "delete", "rm", "remove":
		return r.runDelete(ctx, args)
	case "stats", "analytics":
		return r.runStats(ctx, args)
	case "health", "status":
		return r.runHealth(ctx)
	case "help":
		if err := printHelp(r.io.Out, r.binaryName, r.lang); err != nil {
			return outputWriteFailure(r.io.Err, err)
		}
		return ExitOK
	default:
		// Smart argument detection (AI.md PART 32): a bare URL shortens, a
		// bare slug is looked up.
		if looksLikeURL(command) {
			return r.runShorten(ctx, r.flags.Args)
		}
		if len(r.flags.Args) == 1 && looksLikeSlug(command) {
			return r.runGet(ctx, r.flags.Args)
		}
		if _, err := fmt.Fprintln(r.io.Err, i18n.TranslateFormat(r.lang, "client.unknown_command", map[string]string{"binary": r.binaryName, "command": command})); err != nil {
			return ExitError
		}
		return ExitUsage
	}
}

// splitCommand separates the command word from its arguments.
func splitCommand(args []string) (string, []string) {
	if len(args) == 0 {
		return "", nil
	}
	return args[0], args[1:]
}

// runInteractive launches the TUI, or the setup wizard when the client has
// no server configured yet. A non-terminal invocation with no command is a
// usage error rather than a hang.
func (r *runner) runInteractive(ctx context.Context) int {
	mode := r.displayMode()
	switch mode {
	case "plain":
		if _, err := fmt.Fprintln(r.io.Err, i18n.TranslateFormat(r.lang, "client.no_command_terminal", map[string]string{"binary": r.binaryName})); err != nil {
			return ExitError
		}
		if _, err := fmt.Fprintln(r.io.Err, i18n.TranslateFormat(r.lang, "cli.run_help", map[string]string{"project_name": r.binaryName})); err != nil {
			return ExitError
		}
		return ExitUsage
	case "gui-unavailable":
		r.printer.Error("%s", i18n.Translate(r.lang, "client.gui_unavailable"))
		return ExitUsage
	case "tui-unavailable":
		r.printer.Error("%s", i18n.Translate(r.lang, "client.tui_unavailable"))
		return ExitUsage
	case "gui":
		if !clientconfig.ValidateServerURL(r.cfg.Server.Primary) {
			if code := r.runSetup(ctx); code != ExitOK {
				return code
			}
		}
		if code, handled := runGUI(r); handled {
			return code
		}
		return ExitError
	default:
		if !clientconfig.ValidateServerURL(r.cfg.Server.Primary) {
			if code := r.runSetup(ctx); code != ExitOK {
				return code
			}
		}
		return r.runTUI(ctx)
	}
}

// displayMode resolves the effective display mode. AI.md PART 32 forbids
// UI-mode flags — the only override is display.mode in cli.yml.
func (r *runner) displayMode() string {
	env := display.DetectDisplayEnv()
	switch strings.ToLower(r.cfg.Display.Mode) {
	case "gui":
		if !env.HasDisplay || !guiAvailable() {
			return "gui-unavailable"
		}
		return "gui"
	case "tui":
		if !env.IsTerminal || env.TerminalType == "dumb" {
			return "tui-unavailable"
		}
		return "tui"
	default:
		if env.IsSSH || env.IsMosh {
			if env.IsTerminal {
				return "tui"
			}
			return "plain"
		}
		if env.HasDisplay && guiAvailable() {
			return "gui"
		}
		if env.IsTerminal {
			if env.TerminalType == "dumb" {
				return "plain"
			}
			return "tui"
		}
		return "plain"
	}
}

// runTUI starts the interactive terminal interface.
func (r *runner) runTUI(ctx context.Context) int {
	if code := r.printClientBanner(); code != ExitOK {
		return code
	}
	err := tui.Run(ctx, tui.Options{
		Client:         r.client,
		BinaryName:     r.binaryName,
		Version:        version.Version,
		SaveOwnerToken: r.saveIssuedOwnerToken,
		Theme:          r.cfg.TUI.Theme,
		Mouse:          r.cfg.TUI.Mouse,
		Unicode:        r.cfg.TUI.Unicode,
		Lang:           r.lang,
		ServerLabel:    r.cfg.Server.Primary,
		PageSize:       r.cfg.Defaults.Limit,
	})
	if err != nil {
		return r.fail(err)
	}
	return ExitOK
}

func (r *runner) printClientBanner() int {
	forceColor, _ := color.ParseFlag(r.flags.Color)
	if err := commonbanner.Write(r.io.Out, clientbanner.ClientBanner(r.binaryName, version.Version, r.cfg.Server.Primary, r.lang, forceColor)); err != nil {
		return outputWriteFailure(r.io.Err, err)
	}
	return ExitOK
}

// runSetup runs the first-run configuration wizard.
func (r *runner) runSetup(ctx context.Context) int {
	if !r.paths.IsConfigPath(r.cfg.Path()) {
		return r.fail(fmt.Errorf("setup cannot write to an externally selected config file"))
	}
	result, err := setup.Run(ctx, setup.Options{
		In:            r.io.In,
		Out:           r.io.Out,
		Err:           r.io.Err,
		BinaryName:    r.binaryName,
		CurrentServer: r.cfg.Server.Primary,
		CurrentToken:  r.cfg.Auth.Token,
		UserAgent:     UserAgent(),
		APIVersion:    r.cfg.Server.APIVersion,
		Language:      i18n.CLILanguage(r.flags.Lang, r.cfg.Defaults.Lang),
	})
	if err != nil {
		if _, err := fmt.Fprintln(r.io.Err, i18n.TranslateFormat(r.lang, "cli.error_detail", map[string]string{"binary_name": r.binaryName, "error": err.Error()})); err != nil {
			return ExitError
		}
		return ExitConfig
	}

	r.cfg.Server.Primary = result.Server
	r.cfg.Auth.Token = result.Token
	r.persisted.Server.Primary = result.Server
	if result.Token != "" {
		r.persisted.Auth.Token = result.Token
	}
	if err := r.persisted.Save(); err != nil {
		if _, err := fmt.Fprintln(r.io.Err, i18n.TranslateFormat(r.lang, "cli.error_detail", map[string]string{"binary_name": r.binaryName, "error": err.Error()})); err != nil {
			return ExitError
		}
		return ExitConfig
	}
	r.savedServer = result.Server
	r.tokenSupplied = result.Token != ""
	r.client = api.New(api.Options{
		BaseURL:    r.cfg.Server.Primary,
		APIVersion: r.cfg.Server.APIVersion,
		UserAgent:  UserAgent(),
		Token:      r.cfg.ResolveToken(),
		Language:   r.lang,
		Timeout:    parseDuration(r.cfg.Server.Timeout, 30*time.Second),
		Retry:      r.cfg.Server.Retry,
		RetryDelay: parseDuration(r.cfg.Server.RetryDelay, time.Second),
	})
	r.printer.Message("%s", i18n.TranslateFormat(r.lang, "client.config_saved", map[string]string{"path": r.cfg.Path()}))
	return ExitOK
}

// fail maps an error to the matching exit code from AI.md PART 32.
func (r *runner) fail(err error) int {
	if err == nil {
		return ExitOK
	}
	if errors.Is(err, errNoServerConfigured) {
		r.printer.Error("%s", i18n.TranslateFormat(r.lang, "client.no_server_configured_command", map[string]string{"binary": r.binaryName}))
		return ExitConfig
	}
	r.printer.Error("%s", i18n.TranslateFormat(r.lang, "client.error", map[string]string{"error": err.Error()}))
	switch {
	case errors.Is(err, api.ErrNotFound):
		return ExitNotFound
	case errors.Is(err, api.ErrTokenRevoked), errors.Is(err, api.ErrUnauthorized):
		return ExitAuth
	case errors.Is(err, api.ErrInvalidInput):
		return ExitInvalidData
	case errors.Is(err, context.DeadlineExceeded):
		return ExitConnection
	case strings.Contains(err.Error(), "connect to "):
		return ExitConnection
	default:
		return ExitError
	}
}

// requireServer reports a config error when no server is configured.
func (r *runner) requireServer() error {
	if clientconfig.ValidateServerURL(r.client.BaseURL()) {
		return nil
	}
	return errNoServerConfigured
}

// looksLikeURL reports whether an argument is a destination URL rather than
// a command or slug.
func looksLikeURL(arg string) bool {
	lower := strings.ToLower(arg)
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

// looksLikeSlug reports whether an argument matches the project's short-code
// and custom-slug rules from IDEA.md: 3-20 characters, alphanumeric plus
// hyphens.
func looksLikeSlug(arg string) bool {
	if len(arg) < 3 || len(arg) > 20 {
		return false
	}
	for _, r := range arg {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-':
		default:
			return false
		}
	}
	return true
}

// BinaryName returns the actual (possibly renamed) binary name for display.
func BinaryName() string {
	name := filepath.Base(os.Args[0])
	if runtime.GOOS == "windows" {
		name = strings.TrimSuffix(name, ".exe")
	}
	return name
}
