package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"testing"
	"time"

	"github.com/feng-qi-yun/quicbeam/internal/config"
)

func TestPairingCodeRoundTrip(t *testing.T) {
	in := PairingPayload{
		Addr:       "203.0.113.10:443",
		PSK:        "super-secret-psk-123456",
		CertSHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		ServerName: "www.cloudflare.com",
		ALPN:       "h3",
		PresetID:   "ssh",
		Forwards:   FindPreset("ssh").Forwards,
	}

	code, err := EncodePairingCode(in)
	if err != nil {
		t.Fatalf("EncodePairingCode failed: %v", err)
	}

	// Simulate user pasting with surrounding whitespace/newlines.
	out, err := DecodePairingCode("  " + code[:20] + "\n" + code[20:] + "  ")
	if err != nil {
		t.Fatalf("DecodePairingCode failed: %v", err)
	}
	if out.Addr != in.Addr || out.PSK != in.PSK || out.CertSHA256 != in.CertSHA256 || len(out.Forwards) != 1 {
		t.Fatalf("decoded mismatch: got %+v, want %+v", out, in)
	}

	if _, err := DecodePairingCode("http://invalid"); err == nil {
		t.Fatal("expected error for invalid pairing prefix")
	}
}

func TestServerSecurityAndAuth(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ctrl, err := NewController(ctx, t.TempDir(), "test")
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	defer ctrl.Close()

	// Must reject non-loopback bind address.
	if _, err := NewServer(ctrl, "0.0.0.0:18443"); err == nil {
		t.Fatal("expected error when binding non-loopback address")
	}

	srv, err := NewServer(ctrl, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	go func() { _ = srv.Serve(ctx) }()

	baseURL := "http://" + srv.Addr()

	// 1. Unauthenticated API call must be 401.
	resp, err := http.Get(baseURL + "/api/state")
	if err != nil {
		t.Fatalf("GET /api/state: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}

	// 2. Authenticate via launch URL (?token=...) -> sets cookie and redirects to /.
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	resp, err = client.Get(srv.LaunchURL())
	if err != nil {
		t.Fatalf("GET LaunchURL: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after token auth, got %d", resp.StatusCode)
	}

	// 3. Subsequent /api/state works via cookie.
	resp, err = client.Get(baseURL + "/api/state")
	if err != nil {
		t.Fatalf("GET /api/state with cookie: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with auth cookie, got %d", resp.StatusCode)
	}

	// 4. Cross-origin request must be rejected with 403.
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/reset", bytes.NewReader([]byte("{}")))
	req.Header.Set("Origin", "https://evil.example.com")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("POST with evil Origin: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback Origin, got %d", resp.StatusCode)
	}
}

func TestEndToEndPairingAndAutoSkipOnSecondLaunch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Reserve a free loopback UDP port for the test QUIC server.
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("reserve udp port: %v", err)
	}
	udpPort := udpConn.LocalAddr().(*net.UDPAddr).Port
	_ = udpConn.Close()
	srvListen := fmt.Sprintf("127.0.0.1:%d", udpPort)

	srvDir := t.TempDir()
	cliDir := t.TempDir()

	srvCtrl, err := NewController(ctx, srvDir, "test")
	if err != nil {
		t.Fatalf("NewController server: %v", err)
	}
	defer srvCtrl.Close()

	cliCtrl, err := NewController(ctx, cliDir, "test")
	if err != nil {
		t.Fatalf("NewController client: %v", err)
	}
	defer cliCtrl.Close()

	// 1. Setup Server via Web UI controller.
	srvState, err := srvCtrl.SetupServer(ServerSetupRequest{
		ListenAddr: srvListen,
		PublicAddr: srvListen,
		PresetID:   "custom",
		Forwards: []config.PortForward{
			{Name: "test-tcp", Proto: config.ProtoTCP, Listen: "127.0.0.1:0", Target: "127.0.0.1:22"},
		},
	})
	if err != nil {
		t.Fatalf("SetupServer: %v", err)
	}
	if !srvState.Configured || srvState.Config == nil || srvState.Config.PairingCode == "" {
		t.Fatalf("expected pairing code in server state, got %+v", srvState)
	}

	// 2. Setup Client using Server's pairing code.
	cliState, err := cliCtrl.SetupClient(ClientSetupRequest{
		PairingCode: srvState.Config.PairingCode,
	})
	if err != nil {
		t.Fatalf("SetupClient: %v", err)
	}
	if !cliState.Configured || cliState.Config.Role != config.RoleClient {
		t.Fatalf("unexpected client state: %+v", cliState)
	}

	// 3. Wait for the real loopback QUIC connection & 1 Hz telemetry sample.
	deadline := time.Now().Add(6 * time.Second)
	connected := false
	for time.Now().Before(deadline) {
		pt := cliCtrl.collectPoint(time.Now())
		if pt.Connected && pt.RemoteAddr != "" {
			connected = true
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !connected {
		t.Fatalf("client did not connect to server within timeout; lastErr=%q", cliCtrl.State().LastError)
	}

	// 4. Verify second launch skips wizard automatically by reloading from disk.
	cliCtrl.Close()
	cliCtrl2, err := NewController(ctx, cliDir, "test")
	if err != nil {
		t.Fatalf("NewController reload: %v", err)
	}
	defer cliCtrl2.Close()

	if !cliCtrl2.HasConfig() {
		t.Fatal("expected second launch to detect saved config and skip wizard")
	}

	// Ensure UIState serializes cleanly to JSON.
	if _, err := json.Marshal(cliCtrl2.State()); err != nil {
		t.Fatalf("marshal UIState: %v", err)
	}
}

func TestLogLevelSwitch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ctrl, err := NewController(ctx, t.TempDir(), "test")
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	defer ctrl.Close()

	if got := ctrl.State().LogLevel; got != "info" {
		t.Fatalf("expected default log level info, got %q", got)
	}
	if _, err := ctrl.SetLogLevel("debug"); err != nil {
		t.Fatalf("SetLogLevel debug: %v", err)
	}
	if got := ctrl.State().LogLevel; got != "debug" {
		t.Fatalf("expected log level debug, got %q", got)
	}
	if _, err := ctrl.SetLogLevel("invalid"); err == nil {
		t.Fatal("expected error for invalid log level")
	}
}
