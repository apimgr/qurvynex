package cmd

import (
	"fmt"
	"io"
	"net/url"
	"runtime"
	"strings"

	"github.com/apimgr/qurvynex/src/common/i18n"
	"github.com/apimgr/qurvynex/src/common/version"
)

// helpSyntaxColumn is the width of the flag-syntax column; descriptions
// start after it, separated by "- ", matching the server's --help layout.
const helpSyntaxColumn = 39

// helpEntry is one line of --help: the literal syntax plus the translation
// key holding its description.
type helpEntry struct {
	syntax string
	key    string
}

// helpSection is one titled block of --help.
type helpSection struct {
	titleKey string
	entries  []helpEntry
}

// helpSections mirrors AI.md PART 32 "--help Output" section for section.
// Flag syntax itself is never translated — it is part of the command-line
// contract, not prose.
var helpSections = []helpSection{
	{
		titleKey: "cli.information",
		entries: []helpEntry{
			{"-h, --help", "cli.flag_help"},
			{"-v, --version", "cli.flag_version"},
		},
	},
	{
		titleKey: "cli.shell_integration",
		entries: []helpEntry{
			{"--shell completions [SHELL]", "cli.flag_shell"},
			{"--shell init [SHELL]", "cli.shell_init"},
			{"--shell help", "cli.shell_help"},
		},
	},
	{
		titleKey: "client.connection",
		entries: []helpEntry{
			{"--server URL", "client.flag_server"},
			{"--token TOKEN", "client.flag_token"},
			{"--token-file FILE", "client.flag_token_file"},
			{"--config PATH", "client.flag_config"},
			{"--debug", "cli.flag_debug"},
			{"--color {auto|on|off}", "cli.flag_color"},
			{"--lang CODE", "cli.flag_lang"},
			{"--update [check|yes]", "client.flag_update"},
		},
	},
	{
		titleKey: "client.output",
		entries: []helpEntry{
			{"--output {table|json|yaml|plain|csv}", "client.flag_output"},
			{"--quiet", "client.flag_quiet"},
			{"--verbose", "client.flag_verbose"},
		},
	},
	{
		titleKey: "client.commands",
		entries: []helpEntry{
			{"shorten URL [--slug NAME] [--expire WHEN]", "client.cmd_shorten"},
			{"get SLUG", "client.cmd_get"},
			{"list [--page N] [--limit N]", "client.cmd_list"},
			{"update SLUG [--url URL] [--expire WHEN]", "client.cmd_update"},
			{"delete SLUG [--force]", "client.cmd_delete"},
			{"stats SLUG", "client.cmd_stats"},
			{"health", "client.cmd_health"},
			{"setup", "client.cmd_setup"},
		},
	},
}

// supportedShells is the shell list printed by --help and accepted by
// --shell, from AI.md PART 32 "Shell Completions".
var supportedShells = []string{"bash", "zsh", "fish", "sh", "dash", "ksh", "powershell", "pwsh"}

// helpText builds the full --help output for binaryName in the selected
// output language.
func helpText(binaryName, lang string) string {
	var b strings.Builder

	b.WriteString(i18n.TranslateFormat(lang, "client.description", map[string]string{
		"binary":          binaryName,
		"project_version": version.Version,
		"project_name":    ProjectName,
	}))
	b.WriteString("\n\n")

	b.WriteString(i18n.Translate(lang, "cli.usage"))
	b.WriteString("\n  " + binaryName + " [command] [args] [flags]\n")
	b.WriteString("  " + binaryName + "\n")

	for _, section := range helpSections {
		b.WriteString("\n" + i18n.Translate(lang, section.titleKey) + "\n")
		for _, entry := range section.entries {
			syntax := entry.syntax
			if syntax == "--server URL" && strings.TrimSpace(version.OfficialSite) != "" {
				syntax += " (default: " + strings.TrimSpace(version.OfficialSite) + ")"
			}
			b.WriteString(helpLine(syntax, i18n.Translate(lang, entry.key)))
		}
	}

	b.WriteString("\n")
	b.WriteString(i18n.TranslateFormat(lang, "client.shells", map[string]string{
		"shells": strings.Join(supportedShells, ", "),
	}))
	b.WriteString("\n\n")
	b.WriteString(i18n.Translate(lang, "client.tui_hint"))
	b.WriteString("\n")
	b.WriteString(i18n.TranslateFormat(lang, "cli.run_help", map[string]string{"project_name": binaryName}))
	b.WriteString("\n\nExit Codes (0 success, 1 error, 2 usage; the codes above 2 this binary can return):\n")
	b.WriteString("65  invalid input data              66  input not found\n")
	b.WriteString("69  server unreachable              74  I/O error\n")
	b.WriteString("75  temporary failure, retry        77  permission denied or invalid token\n")
	b.WriteString("78  configuration cannot be used\n")
	return b.String()
}

// helpLine renders one line, padding the syntax column so every description
// starts at the same offset.
func helpLine(syntax, description string) string {
	padding := helpSyntaxColumn - len([]rune(syntax))
	if padding < 1 {
		padding = 1
	}
	return syntax + strings.Repeat(" ", padding) + "- " + description + "\n"
}

// printHelp writes the client --help output.
func printHelp(w io.Writer, binaryName, lang string) error {
	_, err := fmt.Fprint(w, helpText(binaryName, lang))
	return err
}

// printVersion writes the client --version output. AI.md PART 32 requires
// the same layout as the server binary, showing the ACTUAL binary name.
func printVersion(w io.Writer, binaryName, lang string) error {
	nameVersion := i18n.TranslateFormat(lang, "version.name_version", map[string]string{
		"project_name":    binaryName,
		"project_version": version.Version,
	}) + " (" + shortCommitID() + ")"
	lines := []string{
		nameVersion,
		i18n.TranslateFormat(lang, "version.built", map[string]string{"build_date": version.BuildDate}),
		i18n.TranslateFormat(lang, "version.go", map[string]string{"go_version": runtime.Version()}),
		i18n.TranslateFormat(lang, "version.os_arch", map[string]string{
			"goos":   runtime.GOOS,
			"goarch": runtime.GOARCH,
		}),
	}
	for _, line := range lines {
		if _, err := fmt.Fprintln(w, line); err != nil {
			return fmt.Errorf("write version output: %w", err)
		}
	}
	return nil
}

func shortCommitID() string {
	commit := version.CommitID
	if len(commit) > 7 {
		return commit[:7]
	}
	return commit
}

func printVersionServer(out, errOut io.Writer, lang, serverURL, serverVersion string) error {
	compatibility := i18n.Translate(lang, "version.compatibility_unknown")
	cliMajor, cliOK := versionParts(version.Version)
	serverMajor, serverOK := versionParts(serverVersion)
	majorMismatch := cliOK && serverOK && cliMajor[0] != serverMajor[0]
	switch {
	case cliOK && serverOK && !majorMismatch:
		compatibility = i18n.Translate(lang, "version.compatible")
	case majorMismatch:
		compatibility = i18n.Translate(lang, "version.major_mismatch")
	}
	if _, writeErr := fmt.Fprintln(out); writeErr != nil {
		return fmt.Errorf("write version output: %w", writeErr)
	}
	if _, writeErr := fmt.Fprintln(out, i18n.TranslateFormat(lang, "version.server", map[string]string{"url": safeServerLabel(serverURL)})); writeErr != nil {
		return fmt.Errorf("write version output: %w", writeErr)
	}
	if _, writeErr := fmt.Fprintln(out, i18n.TranslateFormat(lang, "version.server_version", map[string]string{"version": serverVersion, "compatibility": compatibility})); writeErr != nil {
		return fmt.Errorf("write version output: %w", writeErr)
	}
	if majorMismatch {
		if _, writeErr := fmt.Fprintln(errOut, i18n.TranslateFormat(lang, "version.warning_major_mismatch", map[string]string{
			"cli_major":    fmt.Sprint(cliMajor[0]),
			"server_major": fmt.Sprint(serverMajor[0]),
		})); writeErr != nil {
			return fmt.Errorf("write version warning: %w", writeErr)
		}
	}
	return nil
}

func safeServerLabel(serverURL string) string {
	parsed, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil {
		return serverURL
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return strings.TrimSuffix(parsed.String(), "/")
}
