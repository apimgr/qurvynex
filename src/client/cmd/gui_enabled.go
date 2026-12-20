//go:build gui && (linux || darwin || windows)

package cmd

import (
	"github.com/apimgr/qurvynex/src/client/gui"
	"github.com/apimgr/qurvynex/src/common/i18n"
)

func runGUI(r *runner) (int, bool) {
	r.printClientBanner()
	if err := gui.RunDashboard(r.client, r.cfg.Server.Primary, r.lang, r.saveIssuedOwnerToken); err != nil {
		r.printer.Error("%s", i18n.TranslateFormat(r.lang, "client.gui_closed", map[string]string{"error": err.Error()}))
		return ExitError, true
	}
	return ExitOK, true
}

func guiAvailable() bool { return true }

func confirmGUIUpdate(lang, current, latest string) (bool, bool, error) {
	confirmed, err := gui.ConfirmUpdate(lang, current, latest)
	return confirmed, true, err
}
