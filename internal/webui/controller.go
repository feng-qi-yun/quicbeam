package webui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/feng-qi-yun/quicbeam/internal/config"
	"github.com/feng-qi-yun/quicbeam/internal/forward"
	qsignal "github.com/feng-qi-yun/quicbeam/internal/signal"
	"github.com/feng-qi-yun/quicbeam/internal/transport"
)

const (
	maxHistoryPoints = 120
	maxLogEntries    = 200
)

// MetricPoint is a 1 Hz telemetry sample pushed to the Web UI via SSE.
type MetricPoint struct {
	TimestampMs     int64   `json:"ts"`
	State           string  `json:"state"` // "stopped", "waiting", "connecting", "connected", "error"
	Connected       bool    `json:"connected"`
	LocalAddr       string  `json:"local_addr,omitempty"`
	RemoteAddr      string  `json:"remote_addr,omitempty"`
	UptimeSec       int64   `json:"uptime_sec"`
	MaxDatagramSize int64   `json:"max_datagram_size"`
	TxMbps          float64 `json:"tx_mbps"`
	RxMbps          float64 `json:"rx_mbps"`
	UDPTxMbps       float64 `json:"udp_tx_mbps"`
	UDPRxMbps       float64 `json:"udp_rx_mbps"`
	LatestRTTMs     float64 `json:"latest_rtt_ms"`
	SmoothedRTTMs   float64 `json:"smoothed_rtt_ms"`
	MinRTTMs        float64 `json:"min_rtt_ms"`
	JitterMs        float64 `json:"jitter_ms"`
	LossPct         float64 `json:"loss_pct"`
	FragsPerSec     float64 `json:"frags_per_sec"`
	CWNDKB          float64 `json:"cwnd_kb"`
	TCPActive       int64   `json:"tcp_active"`
	TCPTotal        uint64  `json:"tcp_total"`
	LastError       string  `json:"last_error,omitempty"`
}

// SSEEvent wraps either a metric tick, a log line, or a state change notification.
type SSEEvent struct {
	Type string `json:"type"` // "metric", "log", "state"
	Data any    `json:"data"`
}

// UIMeta stores auxiliary pairing metadata alongside config.json.
type UIMeta struct {
	PresetID    string               `json:"preset_id,omitempty"`
	PublicAddr  string               `json:"public_addr,omitempty"`
	CertSHA256  string               `json:"cert_sha256,omitempty"`
	PairingCode string               `json:"pairing_code,omitempty"`
	PairForwards []config.PortForward `json:"pair_forwards,omitempty"`
}

// ConfigSummary is the safe, UI-facing view of the active configuration.
type ConfigSummary struct {
	Role           string               `json:"role"`
	ListenAddr     string               `json:"listen_addr,omitempty"`
	RemoteAddr     string               `json:"remote_addr,omitempty"`
	ServerName     string               `json:"server_name,omitempty"`
	ALPN           string               `json:"alpn,omitempty"`
	CertSHA256     string               `json:"cert_sha256,omitempty"`
	AllowedTargets []string             `json:"allowed_targets,omitempty"`
	Signal         *config.SignalConfig `json:"signal,omitempty"`
	Forwards       []config.PortForward `json:"forwards"`
	PresetID       string               `json:"preset_id,omitempty"`
	PublicAddr     string               `json:"public_addr,omitempty"`
	PairingCode    string               `json:"pairing_code,omitempty"`
}

// UIState is returned by GET /api/state to hydrate the frontend on load.
type UIState struct {
	Version           string         `json:"version"`
	Executable        string         `json:"executable,omitempty"`
	DefaultListenAddr string         `json:"default_listen_addr,omitempty"`
	PublicIPNotice    string         `json:"public_ip_notice,omitempty"`
	LogLevel          string         `json:"log_level"`
	Configured        bool           `json:"configured"`
	Running           bool           `json:"running"`
	DataDir           string         `json:"data_dir"`
	LastError         string         `json:"last_error,omitempty"`
	Config            *ConfigSummary `json:"config,omitempty"`
	Presets           []Preset       `json:"presets"`
	History           []MetricPoint  `json:"history"`
	Logs              []LogEntry     `json:"logs"`
}

// ServerSetupRequest configures and starts quicbeam as a Server and generates a pairing code.
type ServerSetupRequest struct {
	ListenAddr     string               `json:"listen_addr"`
	PublicAddr     string               `json:"public_addr"`
	ServerName     string               `json:"server_name"`
	PresetID       string               `json:"preset_id"`
	Forwards       []config.PortForward `json:"forwards"` // client-side forwards embedded in pairing code
	AllowedTargets []string             `json:"allowed_targets"`
	Signal         *config.SignalConfig `json:"signal,omitempty"`
}

// ClientSetupRequest configures and starts quicbeam as a Client from a pairing code or manual fields.
type ClientSetupRequest struct {
	PairingCode string               `json:"pairing_code"`
	RemoteAddr  string               `json:"remote_addr"`
	PresetID    string               `json:"preset_id"`
	Forwards    []config.PortForward `json:"forwards"`
}

// Controller owns the tunnel lifecycle, persisted config, 1 Hz telemetry sampler,
// and SSE subscriber fanout for the Web UI.
type Controller struct {
	version           string
	dataDir           string
	defaultListenAddr string
	logBuf            *LogBuffer
	logLevel          *slog.LevelVar

	mu             sync.RWMutex
	cfg            *config.Config
	meta           UIMeta
	running        bool
	lastErr        string
	publicIPNotice string
	mgr            *forward.Manager
	tunnelStop     context.CancelFunc
	tunnelDone     chan struct{}

	history  []MetricPoint
	prevSnap *forward.StatsSnapshot
	prevAt   time.Time

	subMu sync.Mutex
	subs  map[chan SSEEvent]struct{}

	ctx    context.Context
	cancel context.CancelFunc
}

// DefaultDataDir returns the per-user config directory for quicbeam UI persistence.
func DefaultDataDir() string {
	base, err := os.UserConfigDir()
	if err != nil || base == "" {
		return filepath.Join(".", ".quicbeam")
	}
	return filepath.Join(base, "quicbeam")
}

// NewController initializes the UI controller, loads any persisted config, and
// starts the 1 Hz background telemetry sampler.
func NewController(parent context.Context, dataDir, version string) (*Controller, error) {
	if strings.TrimSpace(dataDir) == "" {
		dataDir = DefaultDataDir()
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir %s: %w", dataDir, err)
	}

	ctx, cancel := context.WithCancel(parent)
	lvl := new(slog.LevelVar)
	lvl.Set(slog.LevelInfo)
	c := &Controller{
		version:  version,
		dataDir:  dataDir,
		logLevel: lvl,
		history:  make([]MetricPoint, 0, maxHistoryPoints),
		subs:     make(map[chan SSEEvent]struct{}),
		ctx:      ctx,
		cancel:   cancel,
	}
	c.logBuf = NewLogBuffer(maxLogEntries, func(e LogEntry) {
		c.broadcast(SSEEvent{Type: "log", Data: e})
	})

	// Best-effort load existing config for seamless second-launch startup.
	_ = c.loadPersisted()

	go c.sampleLoop()
	return c, nil
}

// LogBuffer returns the in-memory log buffer to attach to slog.
func (c *Controller) LogBuffer() *LogBuffer {
	return c.logBuf
}

// LogLevelVar returns the dynamic slog.LevelVar shared by stderr and the Web UI log buffer.
func (c *Controller) LogLevelVar() *slog.LevelVar {
	return c.logLevel
}

// SetLogLevel dynamically updates the active log level (debug/info/warn/error).
func (c *Controller) SetLogLevel(level string) (string, error) {
	parsed, err := ParseLogLevel(level)
	if err != nil {
		return "", err
	}
	c.logLevel.Set(parsed)
	canon := FormatLogLevel(parsed)
	slog.Info("log level updated", "level", canon)
	c.broadcast(SSEEvent{Type: "state", Data: c.State()})
	return canon, nil
}

// Close stops the active tunnel and background sampler.
func (c *Controller) Close() {
	c.StopTunnel()
	c.cancel()
}

// HasConfig reports whether a saved tunnel configuration already exists.
func (c *Controller) HasConfig() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg != nil
}

// InitAutoStart automatically starts the tunnel if a saved configuration exists.
func (c *Controller) InitAutoStart() error {
	if !c.HasConfig() {
		return nil
	}
	return c.StartTunnel()
}

// SetDefaultListenAddr overrides the default server listen address (e.g. from --port 8443).
func (c *Controller) SetDefaultListenAddr(addr string) {
	c.mu.Lock()
	c.defaultListenAddr = strings.TrimSpace(addr)
	c.mu.Unlock()
}

// State returns the full UI hydration snapshot.
func (c *Controller) State() UIState {
	c.mu.RLock()
	defer c.mu.RUnlock()

	hist := make([]MetricPoint, len(c.history))
	copy(hist, c.history)

	defListen := c.defaultListenAddr
	if defListen == "" {
		defListen = ":443"
	}
	exePath, _ := os.Executable()
	st := UIState{
		Version:           c.version,
		Executable:        exePath,
		DefaultListenAddr: defListen,
		PublicIPNotice:    c.publicIPNotice,
		LogLevel:          FormatLogLevel(c.logLevel.Level()),
		Configured:        c.cfg != nil,
		Running:           c.running,
		DataDir:           c.dataDir,
		LastError:         c.lastErr,
		Presets:           BuiltinPresets(),
		History:           hist,
		Logs:              c.logBuf.Recent(),
	}
	if c.cfg != nil {
		st.Config = c.configSummaryLocked()
	}
	return st
}

func (c *Controller) configSummaryLocked() *ConfigSummary {
	if c.cfg == nil {
		return nil
	}
	forwards := c.cfg.Forwards
	if c.cfg.Role == config.RoleServer && len(forwards) == 0 && len(c.meta.PairForwards) > 0 {
		forwards = c.meta.PairForwards
	}
	certPin := c.cfg.CertSHA256
	if certPin == "" {
		certPin = c.meta.CertSHA256
	}
	return &ConfigSummary{
		Role:           c.cfg.Role,
		ListenAddr:     c.cfg.ListenAddr,
		RemoteAddr:     c.cfg.RemoteAddr,
		ServerName:     c.cfg.ServerName,
		ALPN:           c.cfg.ALPN,
		CertSHA256:     certPin,
		AllowedTargets: append([]string(nil), c.cfg.AllowedTargets...),
		Signal:         c.cfg.Signal,
		Forwards:       append([]config.PortForward(nil), forwards...),
		PresetID:       c.meta.PresetID,
		PublicAddr:     c.meta.PublicAddr,
		PairingCode:    c.meta.PairingCode,
	}
}

// Subscribe registers a channel to receive live SSE events.
func (c *Controller) Subscribe() (<-chan SSEEvent, func()) {
	ch := make(chan SSEEvent, 64)
	c.subMu.Lock()
	c.subs[ch] = struct{}{}
	c.subMu.Unlock()

	unsub := func() {
		c.subMu.Lock()
		if _, ok := c.subs[ch]; ok {
			delete(c.subs, ch)
			close(ch)
		}
		c.subMu.Unlock()
	}
	return ch, unsub
}

func (c *Controller) broadcast(ev SSEEvent) {
	c.subMu.Lock()
	defer c.subMu.Unlock()
	for ch := range c.subs {
		select {
		case ch <- ev:
		default:
			// Drop slow subscriber event instead of blocking telemetry/logging.
		}
	}
}

// DiscoverPublicAddr runs built-in STUN discovery to help pre-fill the Server's public address.
func (c *Controller) DiscoverPublicAddr(ctx context.Context) (*qsignal.PeerEndpoint, string, error) {
	stunCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	return qsignal.DiscoverEndpoint(stunCtx, "webui", 0, config.DefaultSTUNServers)
}

// SetupServer generates TLS 1.3 cert/key + random PSK, persists config, generates a pairing code, and starts the server.
func (c *Controller) SetupServer(req ServerSetupRequest) (UIState, error) {
	c.StopTunnel()

	listenAddr := strings.TrimSpace(req.ListenAddr)
	if listenAddr == "" {
		listenAddr = ":443"
	}
	serverName := strings.TrimSpace(req.ServerName)
	if serverName == "" {
		serverName = transport.DefaultServerName
	}

	preset := FindPreset(req.PresetID)
	pairForwards := req.Forwards
	if len(pairForwards) == 0 && req.PresetID != "custom" {
		pairForwards = preset.Forwards
	}

	allowed := req.AllowedTargets
	if len(allowed) == 0 {
		allowed = []string{"127.0.0.1"}
	}

	certPath := filepath.Join(c.dataDir, "server.crt")
	keyPath := filepath.Join(c.dataDir, "server.key")
	certPin, err := transport.GenerateCertFiles(certPath, keyPath, serverName)
	if err != nil {
		return UIState{}, fmt.Errorf("生成自签证书失败: %w", err)
	}
	psk, err := transport.GenerateRandomPSK()
	if err != nil {
		return UIState{}, fmt.Errorf("生成随机 PSK 失败: %w", err)
	}

	var sigCfg *config.SignalConfig
	if req.Signal != nil && strings.TrimSpace(req.Signal.URL) != "" {
		s := *req.Signal
		sigCfg = &s
	}

	cfg := &config.Config{
		Role:           config.RoleServer,
		ListenAddr:     listenAddr,
		ServerName:     serverName,
		ALPN:           transport.DefaultALPN,
		CertFile:       certPath,
		KeyFile:        keyPath,
		PSK:            psk,
		AllowedTargets: allowed,
		Signal:         sigCfg,
		Forwards:       []config.PortForward{}, // Server exposes local services via AllowedTargets; Client binds forwards.
	}
	if err := cfg.Validate(); err != nil {
		return UIState{}, err
	}

	publicAddr := strings.TrimSpace(req.PublicAddr)
	if publicAddr == "" && sigCfg == nil {
		stunCtx, cancel := context.WithTimeout(c.ctx, 2500*time.Millisecond)
		ep, stunSrv, err := qsignal.DiscoverEndpoint(stunCtx, "webui-setup", 0, config.DefaultSTUNServers)
		cancel()
		if err == nil && ep != nil {
			_, port, pErr := net.SplitHostPort(listenAddr)
			if pErr != nil || port == "" {
				port = "443"
			}
			if ep.IPv4 != "" {
				publicAddr = net.JoinHostPort(ep.IPv4, port)
				slog.Info("auto-discovered public IPv4 via STUN for pairing code", "addr", publicAddr, "stun_server", stunSrv)
			} else if len(ep.IPv6) > 0 {
				publicAddr = net.JoinHostPort(ep.IPv6[0], port)
				slog.Info("auto-discovered global IPv6 for pairing code", "addr", publicAddr)
			}
		}
	}

	pairingCode, err := EncodePairingCode(PairingPayload{
		Addr:       publicAddr,
		PSK:        psk,
		CertSHA256: certPin,
		ServerName: serverName,
		ALPN:       cfg.ALPN,
		Signal:     sigCfg,
		PresetID:   preset.ID,
		Forwards:   pairForwards,
	})
	if err != nil {
		return UIState{}, err
	}

	meta := UIMeta{
		PresetID:     preset.ID,
		PublicAddr:   publicAddr,
		CertSHA256:   certPin,
		PairingCode:  pairingCode,
		PairForwards: pairForwards,
	}

	if err := c.savePersisted(cfg, meta); err != nil {
		return UIState{}, err
	}

	c.mu.Lock()
	c.cfg = cfg
	c.meta = meta
	c.lastErr = ""
	c.history = c.history[:0]
	c.prevSnap = nil
	c.mu.Unlock()

	if err := c.StartTunnel(); err != nil {
		return c.State(), err
	}
	return c.State(), nil
}

// SetupClient decodes a pairing code, persists the client config, and starts the client tunnel.
func (c *Controller) SetupClient(req ClientSetupRequest) (UIState, error) {
	c.StopTunnel()

	payload, err := DecodePairingCode(req.PairingCode)
	if err != nil {
		return UIState{}, err
	}

	remoteAddr := strings.TrimSpace(req.RemoteAddr)
	if remoteAddr == "" {
		remoteAddr = strings.TrimSpace(payload.Addr)
	}

	presetID := req.PresetID
	if presetID == "" {
		presetID = payload.PresetID
	}
	forwards := req.Forwards
	if len(forwards) == 0 {
		forwards = payload.Forwards
	}
	if len(forwards) == 0 && presetID != "custom" {
		forwards = FindPreset(presetID).Forwards
	}

	sni := payload.ServerName
	if sni == "" {
		sni = transport.DefaultServerName
	}
	alpn := payload.ALPN
	if alpn == "" {
		alpn = transport.DefaultALPN
	}

	cfg := &config.Config{
		Role:           config.RoleClient,
		RemoteAddr:     remoteAddr,
		ServerName:     sni,
		ALPN:           alpn,
		CertSHA256:     payload.CertSHA256,
		PSK:            payload.PSK,
		AllowedTargets: []string{"127.0.0.1"},
		Signal:         payload.Signal,
		Forwards:       forwards,
	}
	if err := cfg.Validate(); err != nil {
		return UIState{}, err
	}

	meta := UIMeta{
		PresetID:   presetID,
		PublicAddr: remoteAddr,
		CertSHA256: payload.CertSHA256,
	}
	if err := c.savePersisted(cfg, meta); err != nil {
		return UIState{}, err
	}

	c.mu.Lock()
	c.cfg = cfg
	c.meta = meta
	c.lastErr = ""
	c.history = c.history[:0]
	c.prevSnap = nil
	c.mu.Unlock()

	if err := c.StartTunnel(); err != nil {
		return c.State(), err
	}
	return c.State(), nil
}

// StartTunnel launches the configured server or client tunnel in the background.
func (c *Controller) StartTunnel() error {
	c.mu.Lock()
	if c.cfg == nil {
		c.mu.Unlock()
		return errors.New("尚未完成配置，请先选择服务端或客户端并配对")
	}
	if c.running {
		c.mu.Unlock()
		return nil
	}
	cfgCopy := *c.cfg
	tCtx, tCancel := context.WithCancel(c.ctx)
	done := make(chan struct{})
	c.running = true
	c.lastErr = ""
	c.tunnelStop = tCancel
	c.tunnelDone = done
	c.prevSnap = nil
	c.mu.Unlock()

	slog.Info("starting tunnel from Web UI", "role", cfgCopy.Role)

	go func() {
		defer close(done)
		observer := func(m *forward.Manager) {
			c.mu.Lock()
			c.mgr = m
			c.mu.Unlock()
		}

		var err error
		if cfgCopy.Role == config.RoleServer {
			err = forward.RunServerWithObserver(tCtx, &cfgCopy, observer)
		} else {
			err = forward.RunClientWithObserver(tCtx, &cfgCopy, observer)
		}

		c.mu.Lock()
		c.running = false
		c.mgr = nil
		if err != nil && tCtx.Err() == nil {
			c.lastErr = err.Error()
			slog.Error("tunnel stopped with error", "role", cfgCopy.Role, "err", err)
		} else {
			slog.Info("tunnel stopped", "role", cfgCopy.Role)
		}
		c.mu.Unlock()

		c.broadcast(SSEEvent{Type: "state", Data: c.State()})
	}()

	if cfgCopy.Role == config.RoleServer {
		go c.checkServerPublicIPChange(tCtx)
	}

	c.broadcast(SSEEvent{Type: "state", Data: c.State()})
	return nil
}

// checkServerPublicIPChange asynchronously probes STUN on server startup.
// If the public IPv4 changed compared to the previously saved PublicAddr, it
// updates meta.PublicAddr, regenerates the pairing code, persists ui_meta.json,
// and notifies the Web UI.
func (c *Controller) checkServerPublicIPChange(ctx context.Context) {
	c.mu.RLock()
	if c.cfg == nil || c.cfg.Role != config.RoleServer {
		c.mu.RUnlock()
		return
	}
	oldPublic := strings.TrimSpace(c.meta.PublicAddr)
	listenAddr := c.cfg.ListenAddr
	c.mu.RUnlock()

	if oldPublic == "" {
		return
	}
	oldHost, oldPort, err := net.SplitHostPort(oldPublic)
	if err != nil {
		return
	}
	// Only compare when oldHost is a literal IP (skip domain names / loopback test addrs).
	oldIP := net.ParseIP(oldHost)
	if oldIP == nil || oldIP.IsLoopback() {
		return
	}

	ep, stunSrv, err := c.DiscoverPublicAddr(ctx)
	if err != nil || ep == nil || ep.IPv4 == "" {
		return
	}
	if ep.IPv4 == oldHost {
		return
	}

	port := oldPort
	if port == "" {
		if _, p, err := net.SplitHostPort(listenAddr); err == nil && p != "" {
			port = p
		} else {
			port = "443"
		}
	}
	newPublic := net.JoinHostPort(ep.IPv4, port)

	c.mu.Lock()
	if c.cfg == nil || c.cfg.Role != config.RoleServer {
		c.mu.Unlock()
		return
	}
	cfg := *c.cfg
	meta := c.meta
	meta.PublicAddr = newPublic
	code, err := EncodePairingCode(PairingPayload{
		Addr:       newPublic,
		PSK:        cfg.PSK,
		CertSHA256: meta.CertSHA256,
		ServerName: cfg.ServerName,
		ALPN:       cfg.ALPN,
		Signal:     cfg.Signal,
		PresetID:   meta.PresetID,
		Forwards:   meta.PairForwards,
	})
	if err != nil {
		c.mu.Unlock()
		return
	}
	meta.PairingCode = code
	c.meta = meta
	c.publicIPNotice = fmt.Sprintf("检测到公网 IP 已变更（%s → %s，经 %s），配对码已自动更新", oldPublic, newPublic, stunSrv)
	_ = c.savePersisted(&cfg, meta)
	c.mu.Unlock()

	slog.Warn("server public IP changed on startup; pairing code refreshed",
		"old", oldPublic,
		"new", newPublic,
		"stun_server", stunSrv,
	)
	c.broadcast(SSEEvent{Type: "state", Data: c.State()})
}

// StopTunnel gracefully stops the currently running tunnel.
func (c *Controller) StopTunnel() {
	c.mu.Lock()
	stop := c.tunnelStop
	done := c.tunnelDone
	c.tunnelStop = nil
	c.tunnelDone = nil
	c.mu.Unlock()

	if stop != nil {
		stop()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
}

// SwitchServerListenAddr updates the server's UDP listen address (e.g. from :443 to :8443),
// updates the pairing code's port accordingly, persists config, and starts the server.
func (c *Controller) SwitchServerListenAddr(listenAddr string) (UIState, error) {
	listenAddr = strings.TrimSpace(listenAddr)
	if listenAddr == "" {
		return UIState{}, errors.New("listen_addr 不能为空")
	}
	_, newPort, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return UIState{}, fmt.Errorf("无效的监听地址 %q: %w", listenAddr, err)
	}

	c.StopTunnel()

	c.mu.Lock()
	if c.cfg == nil || c.cfg.Role != config.RoleServer {
		c.mu.Unlock()
		return UIState{}, errors.New("当前不是服务端配置")
	}
	cfg := *c.cfg
	meta := c.meta
	c.mu.Unlock()

	cfg.ListenAddr = listenAddr
	if err := cfg.Validate(); err != nil {
		return UIState{}, err
	}

	// Update port in public_addr if it was configured.
	if meta.PublicAddr != "" {
		if h, _, err := net.SplitHostPort(meta.PublicAddr); err == nil {
			meta.PublicAddr = net.JoinHostPort(h, newPort)
		}
	}

	code, err := EncodePairingCode(PairingPayload{
		Addr:       meta.PublicAddr,
		PSK:        cfg.PSK,
		CertSHA256: meta.CertSHA256,
		ServerName: cfg.ServerName,
		ALPN:       cfg.ALPN,
		Signal:     cfg.Signal,
		PresetID:   meta.PresetID,
		Forwards:   meta.PairForwards,
	})
	if err != nil {
		return UIState{}, err
	}
	meta.PairingCode = code

	if err := c.savePersisted(&cfg, meta); err != nil {
		return UIState{}, err
	}

	c.mu.Lock()
	c.cfg = &cfg
	c.meta = meta
	c.lastErr = ""
	c.mu.Unlock()

	if err := c.StartTunnel(); err != nil {
		return c.State(), err
	}
	return c.State(), nil
}

// ResetConfig stops the tunnel and removes saved config so the user can re-pair.
func (c *Controller) ResetConfig() error {
	c.StopTunnel()
	_ = os.Remove(filepath.Join(c.dataDir, "config.json"))
	_ = os.Remove(filepath.Join(c.dataDir, "ui_meta.json"))

	c.mu.Lock()
	c.cfg = nil
	c.meta = UIMeta{}
	c.lastErr = ""
	c.history = c.history[:0]
	c.prevSnap = nil
	c.mu.Unlock()

	c.broadcast(SSEEvent{Type: "state", Data: c.State()})
	return nil
}

func (c *Controller) loadPersisted() error {
	cfgPath := filepath.Join(c.dataDir, "config.json")
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	var meta UIMeta
	if raw, err := os.ReadFile(filepath.Join(c.dataDir, "ui_meta.json")); err == nil {
		_ = json.Unmarshal(raw, &meta)
	}
	c.mu.Lock()
	c.cfg = cfg
	c.meta = meta
	c.mu.Unlock()
	return nil
}

func (c *Controller) savePersisted(cfg *config.Config, meta UIMeta) error {
	cfgBytes, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(c.dataDir, "config.json"), cfgBytes, 0o600); err != nil {
		return err
	}
	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(c.dataDir, "ui_meta.json"), metaBytes, 0o600)
}

func (c *Controller) sampleLoop() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-c.ctx.Done():
			return
		case now := <-ticker.C:
			pt := c.collectPoint(now)
			c.broadcast(SSEEvent{Type: "metric", Data: pt})
		}
	}
}

func (c *Controller) collectPoint(now time.Time) MetricPoint {
	c.mu.Lock()
	defer c.mu.Unlock()

	pt := MetricPoint{
		TimestampMs: now.UnixMilli(),
		State:       "stopped",
		LastError:   c.lastErr,
	}

	if !c.running {
		if c.lastErr != "" {
			pt.State = "error"
		}
		c.prevSnap = nil
		c.appendHistoryLocked(pt)
		return pt
	}

	if c.mgr == nil {
		if c.cfg != nil && c.cfg.Role == config.RoleServer {
			pt.State = "waiting"
		} else {
			pt.State = "connecting"
		}
		c.prevSnap = nil
		c.appendHistoryLocked(pt)
		return pt
	}

	snap := c.mgr.Snapshot()
	if !snap.Connected {
		if snap.Role == config.RoleServer {
			pt.State = "waiting"
		} else {
			pt.State = "connecting"
		}
		c.prevSnap = nil
		c.appendHistoryLocked(pt)
		return pt
	}

	pt.State = "connected"
	pt.Connected = true
	pt.LocalAddr = snap.LocalAddr
	pt.RemoteAddr = snap.RemoteAddr
	pt.UptimeSec = snap.UptimeSec
	pt.MaxDatagramSize = snap.MaxDatagramSize
	pt.LatestRTTMs = round2(snap.LatestRTTMs)
	pt.SmoothedRTTMs = round2(snap.SmoothedRTTMs)
	pt.MinRTTMs = round2(snap.MinRTTMs)
	pt.JitterMs = round2(snap.JitterMs)
	pt.CWNDKB = round2(float64(snap.CWNDBytes) / 1024.0)
	pt.TCPActive = snap.TCPActive
	pt.TCPTotal = snap.TCPTotal

	if c.prevSnap != nil && c.prevSnap.Connected && c.prevSnap.ConnectedAtMs == snap.ConnectedAtMs {
		dt := now.Sub(c.prevAt).Seconds()
		if dt > 0.05 {
			if snap.QuicBytesSent >= c.prevSnap.QuicBytesSent {
				pt.TxMbps = round2(float64(snap.QuicBytesSent-c.prevSnap.QuicBytesSent) * 8 / dt / 1e6)
			}
			if snap.QuicBytesRecv >= c.prevSnap.QuicBytesRecv {
				pt.RxMbps = round2(float64(snap.QuicBytesRecv-c.prevSnap.QuicBytesRecv) * 8 / dt / 1e6)
			}
			if snap.UDPTxBytes >= c.prevSnap.UDPTxBytes {
				pt.UDPTxMbps = round2(float64(snap.UDPTxBytes-c.prevSnap.UDPTxBytes) * 8 / dt / 1e6)
			}
			if snap.UDPRxBytes >= c.prevSnap.UDPRxBytes {
				pt.UDPRxMbps = round2(float64(snap.UDPRxBytes-c.prevSnap.UDPRxBytes) * 8 / dt / 1e6)
			}
			if snap.UDPFragPkts >= c.prevSnap.UDPFragPkts {
				pt.FragsPerSec = round2(float64(snap.UDPFragPkts-c.prevSnap.UDPFragPkts) / dt)
			}
			if snap.QuicPktsSent > c.prevSnap.QuicPktsSent && snap.QuicPktsLost >= c.prevSnap.QuicPktsLost {
				dSent := snap.QuicPktsSent - c.prevSnap.QuicPktsSent
				dLost := snap.QuicPktsLost - c.prevSnap.QuicPktsLost
				if dSent > 0 {
					loss := float64(dLost) / float64(dSent) * 100.0
					if loss > 100 {
						loss = 100
					}
					pt.LossPct = round2(loss)
				}
			}
		}
	}

	snapCopy := snap
	c.prevSnap = &snapCopy
	c.prevAt = now
	c.appendHistoryLocked(pt)
	return pt
}

func (c *Controller) appendHistoryLocked(pt MetricPoint) {
	if len(c.history) >= maxHistoryPoints {
		copy(c.history, c.history[1:])
		c.history[len(c.history)-1] = pt
	} else {
		c.history = append(c.history, pt)
	}
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}
