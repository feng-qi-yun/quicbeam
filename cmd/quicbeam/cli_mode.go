package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/feng-qi-yun/quicbeam/internal/config"
	"github.com/feng-qi-yun/quicbeam/internal/webui"
)

func runRootFlags(args []string) error {
	fs := flag.NewFlagSet("quicbeam", flag.ExitOnError)
	cliMode := fs.Bool("cli", false, "run in CLI mode (interactive wizard or direct flags, no Web UI)")
	port := fs.Int("port", 0, "QUIC tunnel listen port for server mode (e.g. 443 or 8443)")
	uiPort := fs.Int("ui-port", 18443, "local HTTP port for the Web UI (bound to 127.0.0.1)")
	listenAddr := fs.String("listen", "", "explicit loopback HTTP address for Web UI (overrides --ui-port)")
	dataDir := fs.String("data-dir", "", "directory for saved config and certs (defaults to OS user config dir)")
	noOpen := fs.Bool("no-open", false, "do not automatically open the browser in Web UI mode")
	logLevel := fs.String("log-level", "info", "log verbosity level: debug, info, warn, error")

	// Direct CLI flags (used with --cli)
	role := fs.String("role", "", "direct CLI mode role: server or client")
	pairCode := fs.String("pair", "", "pairing code (qb1://...) for direct CLI client mode")
	publicAddr := fs.String("public-addr", "", "public host:port embedded into pairing code (server mode)")
	remoteAddr := fs.String("remote", "", "remote server host:port override (client mode)")
	enableSunshine := fs.Bool("sunshine", true, "include Sunshine/Moonlight forwarding rules (server mode)")
	enableSSH := fs.Bool("ssh", true, "include SSH 2222->22 forwarding rule (server mode)")
	reset := fs.Bool("reset", false, "ignore saved config and re-run CLI setup")

	if err := fs.Parse(args); err != nil {
		return err
	}

	if *port < 0 || *port > 65535 {
		return fmt.Errorf("invalid --port %d (must be 1..65535)", *port)
	}
	if *uiPort <= 0 || *uiPort > 65535 {
		return fmt.Errorf("invalid --ui-port %d (must be 1..65535)", *uiPort)
	}
	if _, err := webui.ParseLogLevel(*logLevel); err != nil {
		return err
	}

	if *cliMode {
		return runCLIMode(cliOptions{
			dataDir:    *dataDir,
			port:       *port,
			logLevel:   *logLevel,
			role:       strings.ToLower(strings.TrimSpace(*role)),
			pairCode:   strings.TrimSpace(*pairCode),
			publicAddr: strings.TrimSpace(*publicAddr),
			remoteAddr: strings.TrimSpace(*remoteAddr),
			sunshine:   *enableSunshine,
			ssh:        *enableSSH,
			reset:      *reset,
		})
	}

	uiListen := strings.TrimSpace(*listenAddr)
	if uiListen == "" {
		uiListen = fmt.Sprintf("127.0.0.1:%d", *uiPort)
	}
	defaultTunnelListen := ""
	if *port > 0 {
		defaultTunnelListen = fmt.Sprintf(":%d", *port)
	}
	return startWebUI(uiListen, *dataDir, defaultTunnelListen, *logLevel, *noOpen)
}

type cliOptions struct {
	dataDir    string
	port       int
	logLevel   string
	role       string
	pairCode   string
	publicAddr string
	remoteAddr string
	sunshine   bool
	ssh        bool
	reset      bool
}

func runCLIMode(opts cliOptions) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ctrl, err := webui.NewController(ctx, opts.dataDir, version)
	if err != nil {
		return err
	}
	defer ctrl.Close()

	if _, err := ctrl.SetLogLevel(opts.logLevel); err != nil {
		return err
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: ctrl.LogLevelVar()})))

	if opts.port > 0 {
		ctrl.SetDefaultListenAddr(fmt.Sprintf(":%d", opts.port))
	}

	switch {
	case opts.role == config.RoleServer:
		existing := ctrl.State()
		if ctrl.HasConfig() && !opts.reset && existing.Config != nil && existing.Config.Role == config.RoleServer {
			if opts.port > 0 && existing.Config.ListenAddr != fmt.Sprintf(":%d", opts.port) {
				st, err := ctrl.SwitchServerListenAddr(fmt.Sprintf(":%d", opts.port))
				if err != nil {
					return err
				}
				printCLIServerSummary(st)
			} else {
				if err := ctrl.InitAutoStart(); err != nil {
					return err
				}
				printCLIServerSummary(ctrl.State())
			}
			break
		}
		listenAddr := ":443"
		if opts.port > 0 {
			listenAddr = fmt.Sprintf(":%d", opts.port)
		}
		forwards := buildPresetForwards(opts.sunshine, opts.ssh)
		st, err := ctrl.SetupServer(webui.ServerSetupRequest{
			ListenAddr:     listenAddr,
			PublicAddr:     opts.publicAddr,
			PresetID:       presetIDFor(opts.sunshine, opts.ssh),
			Forwards:       forwards,
			AllowedTargets: []string{"127.0.0.1"},
		})
		if err != nil {
			return err
		}
		printCLIServerSummary(st)

	case opts.role == config.RoleClient:
		if opts.pairCode == "" {
			return fmt.Errorf("--pair <qb1://...> is required when using --cli --role client")
		}
		st, err := ctrl.SetupClient(webui.ClientSetupRequest{
			PairingCode: opts.pairCode,
			RemoteAddr:  opts.remoteAddr,
		})
		if err != nil {
			return err
		}
		printCLIClientSummary(st)

	case opts.role != "":
		return fmt.Errorf("invalid --role %q (must be server or client)", opts.role)

	case ctrl.HasConfig() && !opts.reset:
		if opts.port > 0 && ctrl.State().Config != nil && ctrl.State().Config.Role == config.RoleServer {
			st, err := ctrl.SwitchServerListenAddr(fmt.Sprintf(":%d", opts.port))
			if err != nil {
				return err
			}
			printCLIServerSummary(st)
		} else {
			if err := ctrl.InitAutoStart(); err != nil {
				return err
			}
			st := ctrl.State()
			if st.Config != nil && st.Config.Role == config.RoleServer {
				printCLIServerSummary(st)
			} else {
				printCLIClientSummary(st)
			}
		}

	default:
		if err := runInteractiveCLISetup(ctx, ctrl, opts.port); err != nil {
			return err
		}
	}

	slog.Info("QuicBeam CLI running; press Ctrl+C to stop")
	<-ctx.Done()
	return nil
}

func runInteractiveCLISetup(ctx context.Context, ctrl *webui.Controller, defaultPort int) error {
	reader := bufio.NewReader(os.Stdin)
	prompt := func(label, def string) string {
		if def != "" {
			fmt.Printf("%s [%s]: ", label, def)
		} else {
			fmt.Printf("%s: ", label)
		}
		line, _ := reader.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return def
		}
		return line
	}

	fmt.Println("=== QuicBeam 交互式 CLI 配置 ===")
	fmt.Println("1) 服务端 (Server / 被控端)")
	fmt.Println("2) 客户端 (Client / 主控端)")
	choice := prompt("请选择角色 (1/2)", "1")

	if choice == "2" || strings.EqualFold(choice, "client") {
		code := prompt("请粘贴服务端配对码 (qb1://...)", "")
		if code == "" {
			return fmt.Errorf("配对码不能为空")
		}
		remote := prompt("服务端地址覆盖（直接回车使用配对码中的地址）", "")
		st, err := ctrl.SetupClient(webui.ClientSetupRequest{
			PairingCode: code,
			RemoteAddr:  remote,
		})
		if err != nil {
			return err
		}
		printCLIClientSummary(st)
		return nil
	}

	portStr := "443"
	if defaultPort > 0 {
		portStr = fmt.Sprintf("%d", defaultPort)
	}
	portStr = prompt("监听 UDP 端口", portStr)
	listenAddr := portStr
	if !strings.Contains(listenAddr, ":") {
		listenAddr = ":" + listenAddr
	}

	pubDefault := ""
	if strings.EqualFold(prompt("是否立即通过 STUN 自动探测公网 IP? (Y/n)", "Y"), "y") {
		fmt.Println("正在探测 STUN 公网地址...")
		if ep, srv, err := ctrl.DiscoverPublicAddr(ctx); err == nil && ep != nil && ep.IPv4 != "" {
			p := strings.TrimPrefix(listenAddr, ":")
			pubDefault = fmt.Sprintf("%s:%s", ep.IPv4, p)
			fmt.Printf("STUN (%s) 探测到: %s\n", srv, pubDefault)
		} else {
			fmt.Printf("STUN 探测未成功 (%v)，可手动填写或留空\n", err)
		}
	}
	pubAddr := prompt("写入配对码的公网地址 (host:port，可留空)", pubDefault)
	incSun := !strings.EqualFold(prompt("启用 Sunshine / Moonlight 串流转发规则? (Y/n)", "Y"), "n")
	incSSH := !strings.EqualFold(prompt("启用 SSH 远程运维 (2222 -> 22)? (Y/n)", "Y"), "n")

	st, err := ctrl.SetupServer(webui.ServerSetupRequest{
		ListenAddr:     listenAddr,
		PublicAddr:     pubAddr,
		PresetID:       presetIDFor(incSun, incSSH),
		Forwards:       buildPresetForwards(incSun, incSSH),
		AllowedTargets: []string{"127.0.0.1"},
	})
	if err != nil {
		return err
	}
	printCLIServerSummary(st)
	return nil
}

func buildPresetForwards(sunshine, ssh bool) []config.PortForward {
	var out []config.PortForward
	if ssh {
		out = append(out, webui.FindPreset("ssh").Forwards...)
	}
	if sunshine {
		out = append(out, webui.FindPreset("moonlight").Forwards...)
	}
	return out
}

func presetIDFor(sunshine, ssh bool) string {
	switch {
	case sunshine && ssh:
		return "moonlight-ssh"
	case sunshine:
		return "moonlight"
	case ssh:
		return "ssh"
	default:
		return "custom"
	}
}

func printCLIServerSummary(st webui.UIState) {
	if st.Config == nil {
		return
	}
	fmt.Printf("\n[Server] 监听地址 : %s\n", st.Config.ListenAddr)
	if st.Config.PublicAddr != "" {
		fmt.Printf("[Server] 公网地址 : %s\n", st.Config.PublicAddr)
	}
	if st.Config.PairingCode != "" {
		fmt.Printf("[Server] 配对码   :\n%s\n\n", st.Config.PairingCode)
	}
}

func printCLIClientSummary(st webui.UIState) {
	if st.Config == nil {
		return
	}
	fmt.Printf("\n[Client] 目标服务端 : %s\n", st.Config.RemoteAddr)
	fmt.Printf("[Client] 转发规则数 : %d 条\n\n", len(st.Config.Forwards))
}
