package webui

import "github.com/feng-qi-yun/quicbeam/internal/config"

// Preset describes a selectable port-forwarding template shown in the first-launch wizard.
type Preset struct {
	ID          string               `json:"id"`
	Name        string               `json:"name"`
	Description string               `json:"description"`
	Default     bool                 `json:"default,omitempty"`
	Forwards    []config.PortForward `json:"forwards"`
}

// BuiltinPresets returns the port-forwarding presets offered during initial setup.
func BuiltinPresets() []Preset {
	sshRule := config.PortForward{
		Name:   "ssh",
		Proto:  config.ProtoTCP,
		Listen: "127.0.0.1:2222",
		Target: "127.0.0.1:22",
	}
	moonlightRules := []config.PortForward{
		{Name: "sunshine-https", Proto: config.ProtoTCP, Listen: "127.0.0.1:47984", Target: "127.0.0.1:47984"},
		{Name: "sunshine-http", Proto: config.ProtoTCP, Listen: "127.0.0.1:47989", Target: "127.0.0.1:47989"},
		{Name: "sunshine-web-ui", Proto: config.ProtoTCP, Listen: "127.0.0.1:47990", Target: "127.0.0.1:47990"},
		{Name: "sunshine-rtsp-tcp", Proto: config.ProtoTCP, Listen: "127.0.0.1:48010", Target: "127.0.0.1:48010"},
		{Name: "sunshine-video-udp", Proto: config.ProtoUDP, Listen: "127.0.0.1:47998", Target: "127.0.0.1:47998"},
		{Name: "sunshine-control-udp", Proto: config.ProtoUDP, Listen: "127.0.0.1:47999", Target: "127.0.0.1:47999"},
		{Name: "sunshine-audio-udp", Proto: config.ProtoUDP, Listen: "127.0.0.1:48000", Target: "127.0.0.1:48000"},
		{Name: "sunshine-mic-udp", Proto: config.ProtoUDP, Listen: "127.0.0.1:48002", Target: "127.0.0.1:48002"},
		{Name: "sunshine-rtsp-udp", Proto: config.ProtoUDP, Listen: "127.0.0.1:48010", Target: "127.0.0.1:48010"},
	}

	moonlightAndSSH := append([]config.PortForward{sshRule}, moonlightRules...)

	return []Preset{
		{
			ID:          "moonlight-ssh",
			Name:        "Moonlight / Sunshine + SSH（推荐默认）",
			Description: "一键转发 Sunshine 串流全部 TCP/UDP 端口（47984-48010）及 SSH（本地 2222 → 远端 22）。",
			Default:     true,
			Forwards:    moonlightAndSSH,
		},
		{
			ID:          "moonlight",
			Name:        "仅 Moonlight / Sunshine 串流",
			Description: "仅转发 Sunshine 视频、音频、控制与信令端口，不暴露 SSH 端口。",
			Forwards:    moonlightRules,
		},
		{
			ID:          "ssh",
			Name:        "仅 SSH 远程运维",
			Description: "仅将远端 SSH 22 端口映射到本地 127.0.0.1:2222。",
			Forwards:    []config.PortForward{sshRule},
		},
		{
			ID:          "custom",
			Name:        "自定义端口转发",
			Description: "手动添加需要的 TCP / UDP 映射规则。",
			Forwards:    []config.PortForward{},
		},
	}
}

// FindPreset looks up a built-in preset by ID, falling back to the default preset.
func FindPreset(id string) Preset {
	presets := BuiltinPresets()
	for _, p := range presets {
		if p.ID == id {
			return p
		}
	}
	return presets[0]
}
