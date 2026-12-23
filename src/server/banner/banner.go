package banner

import (
	"os"
	"strings"
	"time"
	_ "time/tzdata"

	common "github.com/apimgr/qurvynex/src/common/banner"
	"github.com/apimgr/qurvynex/src/common/i18n"
)

const defaultTimezone = "America/New_York"

// FormatStartupDateTime formats the startup time in the configured TZ.
func FormatStartupDateTime(value time.Time) string {
	timezone := strings.TrimSpace(os.Getenv("TZ"))
	if timezone == "" {
		timezone = defaultTimezone
	}
	location, err := time.LoadLocation(timezone)
	if err != nil {
		location, err = time.LoadLocation(defaultTimezone)
	}
	if err != nil {
		location = time.UTC
	}
	return value.In(location).Format("January 02, 2006 at 15:04:05 MST")
}

// ServerBannerInfo contains the values resolved by server startup.
type ServerBannerInfo struct {
	AppName         string
	Version         string
	AppMode         string
	StartupDatetime string
	URLs            []string
	OnionURL        string
	I2PURL          string
	SMTPAddress     string
	AdminToken      string
	Lang            string
	ForceColor      *bool
}

func serverBanner(info ServerBannerInfo) common.Banner {
	label := func(key string) string { return i18n.Translate(info.Lang, key) }
	modeIcon := "🔒"
	if strings.HasPrefix(info.AppMode, "development") {
		modeIcon = "🔧"
	}
	banner := common.Banner{
		Groups: [][]common.Line{
			{{Plain: info.AppName + " · " + info.Version, Fancy: "🚀 " + info.AppName + " · 📦 " + info.Version}},
			{{Icon: modeIcon, Plain: label("cli.running_in_mode_label") + ": " + info.AppMode}},
		},
		Micro:      info.AppName,
		ForceColor: info.ForceColor,
	}
	var overlays []common.Line
	for _, item := range []struct{ icon, key, value string }{
		{"🧅", "cli.banner_onion_label", info.OnionURL},
		{"🔗", "cli.banner_i2p_label", info.I2PURL},
		{"📧", "cli.banner_smtp_label", info.SMTPAddress},
	} {
		if item.value != "" {
			overlays = append(overlays, common.Line{Icon: item.icon, Plain: label(item.key) + ": " + item.value})
		}
	}
	banner.Groups = append(banner.Groups, overlays)
	var addresses []common.Line
	for _, address := range info.URLs {
		addresses = append(addresses, common.Line{Icon: "📡", Plain: label("cli.banner_listening_label") + " " + address})
	}
	addresses = append(addresses, common.Line{Icon: "✅", Plain: label("cli.banner_started_label") + " " + info.StartupDatetime})
	banner.Groups = append(banner.Groups, addresses)
	if len(info.URLs) > 0 {
		banner.Micro += " " + info.URLs[0]
	}
	if info.AdminToken != "" {
		banner.After = append(banner.After, label("cli.banner_admin_token_label")+": "+info.AdminToken)
	}
	return banner
}

// PrintServerStartupBanner delegates output to the shared binary renderer.
func PrintServerStartupBanner(info ServerBannerInfo) error {
	return common.Print(serverBanner(info))
}
