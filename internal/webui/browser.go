package webui

import (
	"fmt"
	"os/exec"
	"runtime"
)

// OpenBrowser launches the default OS browser to url without blocking.
func OpenBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	case "linux":
		cmd = exec.Command("xdg-open", url)
	default:
		return fmt.Errorf("unsupported platform for opening browser: %s", runtime.GOOS)
	}
	return cmd.Start()
}
