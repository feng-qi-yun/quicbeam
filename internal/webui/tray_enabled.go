//go:build linux || windows

package webui

import (
	"context"
	_ "embed"
	"log/slog"
	"os"
	"runtime"

	"fyne.io/systray"
)

//go:embed assets/icon.png
var trayIconPNG []byte

//go:embed assets/icon.ico
var trayIconICO []byte

// RunWithTray runs the Web UI HTTP server alongside a native pure-Go system tray icon
// (Windows bottom-right notification area / Ubuntu GNOME top-right AppIndicator).
// In headless Linux environments (no D-Bus session or --no-open), it serves HTTP directly.
func RunWithTray(ctx context.Context, cancel context.CancelFunc, ctrl *Controller, srv *Server, enableTray bool) error {
	if !enableTray {
		return srv.Serve(ctx)
	}
	if runtime.GOOS == "linux" && os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		slog.Debug("no D-Bus session bus detected; skipping Linux system tray")
		return srv.Serve(ctx)
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ctx)
		systray.Quit()
	}()

	go func() {
		<-ctx.Done()
		systray.Quit()
	}()

	onReady := func() {
		if runtime.GOOS == "windows" {
			systray.SetIcon(trayIconICO)
		} else {
			systray.SetIcon(trayIconPNG)
		}
		systray.SetTitle("QuicBeam")
		systray.SetTooltip("QuicBeam - UDP 443 低延迟隧道")

		mOpen := systray.AddMenuItem("打开控制台", "在浏览器中打开 QuicBeam Web UI")
		mRestart := systray.AddMenuItem("重启隧道", "重新连接或重启 QuicBeam 隧道")
		systray.AddSeparator()
		mQuit := systray.AddMenuItem("退出 QuicBeam", "停止隧道并退出程序")

		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-mOpen.ClickedCh:
					if err := OpenBrowser(srv.LaunchURL()); err != nil {
						slog.Warn("open browser from tray failed", "err", err)
					}
				case <-mRestart.ClickedCh:
					ctrl.StopTunnel()
					if err := ctrl.StartTunnel(); err != nil {
						slog.Warn("restart tunnel from tray failed", "err", err)
					}
				case <-mQuit.ClickedCh:
					cancel()
					systray.Quit()
					return
				}
			}
		}()
	}

	onExit := func() {
		cancel()
	}

	systray.Run(onReady, onExit)
	return <-errCh
}
