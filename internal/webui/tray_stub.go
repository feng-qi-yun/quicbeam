//go:build !linux && !windows

package webui

import "context"

// RunWithTray falls back to serving the Web UI HTTP server directly on platforms
// where pure-Go CGO_ENABLED=0 system tray is not used (e.g. macOS cross-builds).
func RunWithTray(ctx context.Context, _ context.CancelFunc, _ *Controller, srv *Server, _ bool) error {
	return srv.Serve(ctx)
}
