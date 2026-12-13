//go:build !gui || (!linux && !darwin && !windows)

package cmd

func runGUI(*runner) (int, bool) { return ExitOK, false }

func guiAvailable() bool { return false }

func confirmGUIUpdate(string, string, string) (bool, bool, error) {
	return false, false, nil
}
