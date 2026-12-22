package forward

import (
	"time"
)

// StatsSnapshot holds a point-in-time telemetry snapshot of the tunnel Manager
// and its active QUIC Session (if any).
type StatsSnapshot struct {
	Role            string  `json:"role"`
	Connected       bool    `json:"connected"`
	LocalAddr       string  `json:"local_addr,omitempty"`
	RemoteAddr      string  `json:"remote_addr,omitempty"`
	ConnectedAtMs   int64   `json:"connected_at_ms,omitempty"`
	UptimeSec       int64   `json:"uptime_sec"`
	MaxDatagramSize int64   `json:"max_datagram_size"`
	LatestRTTMs     float64 `json:"latest_rtt_ms"`
	SmoothedRTTMs   float64 `json:"smoothed_rtt_ms"`
	MinRTTMs        float64 `json:"min_rtt_ms"`
	JitterMs        float64 `json:"jitter_ms"`
	CWNDBytes       uint64  `json:"cwnd_bytes"`
	QuicBytesSent   uint64  `json:"quic_bytes_sent"`
	QuicBytesRecv   uint64  `json:"quic_bytes_recv"`
	QuicPktsSent    uint64  `json:"quic_pkts_sent"`
	QuicPktsRecv    uint64  `json:"quic_pkts_recv"`
	QuicPktsLost    uint64  `json:"quic_pkts_lost"`
	QuicBytesLost   uint64  `json:"quic_bytes_lost"`
	UDPTxBytes      uint64  `json:"udp_tx_bytes"`
	UDPRxBytes      uint64  `json:"udp_rx_bytes"`
	UDPTxPkts       uint64  `json:"udp_tx_pkts"`
	UDPRxPkts       uint64  `json:"udp_rx_pkts"`
	UDPFragPkts     uint64  `json:"udp_frag_pkts"`
	TCPActive       int64   `json:"tcp_active"`
	TCPTotal        uint64  `json:"tcp_total"`
}

// Snapshot returns a thread-safe point-in-time snapshot of the current tunnel session.
func (m *Manager) Snapshot() StatsSnapshot {
	snap := StatsSnapshot{
		Role: m.role,
	}
	sess := m.activeSession()
	if sess == nil || sess.conn == nil {
		return snap
	}

	snap.Connected = true
	if la := sess.conn.LocalAddr(); la != nil {
		snap.LocalAddr = la.String()
	}
	if ra := sess.conn.RemoteAddr(); ra != nil {
		snap.RemoteAddr = ra.String()
	}
	if !sess.connectedAt.IsZero() {
		snap.ConnectedAtMs = sess.connectedAt.UnixMilli()
		snap.UptimeSec = int64(time.Since(sess.connectedAt).Seconds())
	}

	cs := sess.conn.ConnectionStats()
	snap.LatestRTTMs = float64(cs.LatestRTT.Microseconds()) / 1000.0
	snap.SmoothedRTTMs = float64(cs.SmoothedRTT.Microseconds()) / 1000.0
	snap.MinRTTMs = float64(cs.MinRTT.Microseconds()) / 1000.0
	snap.JitterMs = float64(cs.MeanDeviation.Microseconds()) / 1000.0
	snap.CWNDBytes = cs.CongestionWindow
	snap.QuicBytesSent = cs.BytesSent
	snap.QuicBytesRecv = cs.BytesReceived
	snap.QuicPktsSent = cs.PacketsSent
	snap.QuicPktsRecv = cs.PacketsReceived
	snap.QuicPktsLost = cs.PacketsLost
	snap.QuicBytesLost = cs.BytesLost

	snap.MaxDatagramSize = sess.maxDgramSize.Load()
	snap.UDPTxBytes = sess.udpTxBytes.Load()
	snap.UDPRxBytes = sess.udpRxBytes.Load()
	snap.UDPTxPkts = sess.udpTxPkts.Load()
	snap.UDPRxPkts = sess.udpRxPkts.Load()
	snap.UDPFragPkts = sess.udpFragPkts.Load()
	snap.TCPActive = sess.tcpActive.Load()
	snap.TCPTotal = sess.tcpTotal.Load()

	return snap
}
