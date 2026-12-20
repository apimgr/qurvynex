// Package banner builds the CLI client's startup lines for the shared renderer.
package banner

import (
	common "github.com/apimgr/qurvynex/src/common/banner"
	"github.com/apimgr/qurvynex/src/common/i18n"
)

// ClientBanner returns the two CLI identity and server lines.
func ClientBanner(binaryName, version, serverURL, lang string, forceColor *bool) common.Banner {
	serverLine := i18n.Translate(lang, "cli.banner_server_label") + ": " + serverURL
	return common.Banner{
		Groups: [][]common.Line{
			{{Plain: binaryName + " · " + version, Fancy: "🚀 " + binaryName + " · 📦 " + version}},
			{{Icon: "📡", Plain: serverLine}},
		},
		Micro:      binaryName + " " + serverURL,
		ForceColor: forceColor,
	}
}
