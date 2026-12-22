package webui

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/feng-qi-yun/quicbeam/internal/config"
)

const pairingPrefix = "qb1://"

// PairingPayload contains everything a Client needs to pair with a Server in one copy-paste.
type PairingPayload struct {
	Version    int                  `json:"v"`
	Addr       string               `json:"addr,omitempty"`
	PSK        string               `json:"psk"`
	CertSHA256 string               `json:"cert_sha256,omitempty"`
	ServerName string               `json:"sni,omitempty"`
	ALPN       string               `json:"alpn,omitempty"`
	Signal     *config.SignalConfig `json:"signal,omitempty"`
	PresetID   string               `json:"preset,omitempty"`
	Forwards   []config.PortForward `json:"forwards,omitempty"`
}

// EncodePairingCode serializes a PairingPayload into a compact qb1://... string.
func EncodePairingCode(p PairingPayload) (string, error) {
	p.Version = 1
	if strings.TrimSpace(p.PSK) == "" {
		return "", fmt.Errorf("psk is required in pairing code")
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("marshal pairing payload: %w", err)
	}
	return pairingPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodePairingCode parses a qb1://... pairing code back into a PairingPayload.
func DecodePairingCode(code string) (PairingPayload, error) {
	trimmed := strings.TrimSpace(code)
	trimmed = strings.Join(strings.Fields(trimmed), "")
	if !strings.HasPrefix(trimmed, pairingPrefix) {
		return PairingPayload{}, fmt.Errorf("无效的配对码格式（应以 %s 开头）", pairingPrefix)
	}
	encoded := strings.TrimPrefix(trimmed, pairingPrefix)
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return PairingPayload{}, fmt.Errorf("配对码解码失败: %w", err)
	}
	var p PairingPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return PairingPayload{}, fmt.Errorf("配对码内容解析失败: %w", err)
	}
	if p.Version != 1 {
		return PairingPayload{}, fmt.Errorf("不支持的配对码版本: %d", p.Version)
	}
	if strings.TrimSpace(p.PSK) == "" {
		return PairingPayload{}, fmt.Errorf("配对码缺少 PSK")
	}
	return p, nil
}
