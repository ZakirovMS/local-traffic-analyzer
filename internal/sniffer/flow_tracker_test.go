package sniffer

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/ZakirovMS/local-traffic-analyzer/internal/ltalog"
)

func TestNewFlowTracker(t *testing.T) {
	tracker := NewFlowTracker()
	if tracker == nil {
		t.Fatal("NewFlowTracker() returned nil")
	}
	if tracker.flows == nil {
		t.Fatal("NewFlowTracker() created a nil flows map")
	}
	if len(tracker.flows) != 0 {
		t.Errorf("new tracker contains %d flows, want 0", len(tracker.flows))
	}
}

func TestAddPacketCreatesFlow(t *testing.T) {
	tracker := NewFlowTracker()
	packetTime := time.Date(2026, time.December, 17, 10, 0, 0, 0, time.UTC)
	srcIP := net.ParseIP("192.0.2.10")
	dstIP := net.ParseIP("198.51.100.20")
	flags := &TCPFlags{SYN: true}

	tracker.AddPacket(srcIP, dstIP, 51000, 443, "tcp", 64, packetTime, flags)

	if len(tracker.flows) != 1 {
		t.Fatalf("flow count = %d, want 1", len(tracker.flows))
	}

	key := makeFlowKey(
		endpoint{ip: srcIP.String(), port: 51000},
		endpoint{ip: dstIP.String(), port: 443},
		"tcp",
	)
	flow, ok := tracker.flows[key]
	if !ok {
		t.Fatalf("flow with key %q was not created", key)
	}

	if flow.origin.ip != srcIP.String() || flow.origin.port != 51000 {
		t.Errorf("origin = %+v, want %s:51000", flow.origin, srcIP)
	}
	if flow.responder.ip != dstIP.String() || flow.responder.port != 443 {
		t.Errorf("responder = %+v, want %s:443", flow.responder, dstIP)
	}
	if flow.log.RespPort != 443 {
		t.Errorf("RespPort = %d, want 443", flow.log.RespPort)
	}
	if flow.log.Proto != "tcp" {
		t.Errorf("Proto = %q, want tcp", flow.log.Proto)
	}
	if flow.log.ConnState != "S0" {
		t.Errorf("ConnState = %q, want S0", flow.log.ConnState)
	}
	if flow.log.OrigPkts != 1 || flow.log.OrigIPBytes != 64 {
		t.Errorf("origin statistics = packets:%d bytes:%d, want packets:1 bytes:64", flow.log.OrigPkts, flow.log.OrigIPBytes)
	}
	if flow.log.RespIPBytes != 0 {
		t.Errorf("RespIPBytes = %d, want 0", flow.log.RespIPBytes)
	}
	if !flow.lastSeen.Equal(packetTime) {
		t.Errorf("lastSeen = %s, want %s", flow.lastSeen, packetTime)
	}
	if !flow.log.FirstPacketTimestamp.Equal(packetTime) {
		t.Errorf("FirstPacketTimestamp = %s, want %s", flow.log.FirstPacketTimestamp, packetTime)
	}
	if !flow.log.LastPacketTimestamp.Equal(packetTime) {
		t.Errorf("LastPacketTimestamp = %s, want %s", flow.log.LastPacketTimestamp, packetTime)
	}
}

func TestAddPacketUpdatesBidirectionalFlowAndStats(t *testing.T) {
	tracker := NewFlowTracker()
	originIP := net.ParseIP("192.0.2.10")
	responderIP := net.ParseIP("198.51.100.20")
	start := time.Date(2026, time.December, 17, 10, 0, 0, 0, time.UTC)

	tracker.AddPacket(originIP, responderIP, 51000, 443, "tcp", 60, start, &TCPFlags{SYN: true})
	tracker.AddPacket(responderIP, originIP, 443, 51000, "tcp", 70, start.Add(time.Second), &TCPFlags{SYN: true, ACK: true})
	tracker.AddPacket(originIP, responderIP, 51000, 443, "tcp", 55, start.Add(2*time.Second), &TCPFlags{ACK: true})

	if len(tracker.flows) != 1 {
		t.Fatalf("reverse-direction packets created separate flows: got %d flows, want 1", len(tracker.flows))
	}
	key := makeFlowKey(
		endpoint{ip: originIP.String(), port: 51000},
		endpoint{ip: responderIP.String(), port: 443},
		"tcp",
	)
	flow := tracker.flows[key]
	if flow == nil {
		t.Fatalf("flow with key %q was not found", key)
	}

	if flow.log.OrigPkts != 2 {
		t.Errorf("OrigPkts = %d, want 2", flow.log.OrigPkts)
	}
	if flow.log.OrigIPBytes != 115 {
		t.Errorf("OrigIPBytes = %d, want 115", flow.log.OrigIPBytes)
	}
	if flow.log.RespIPBytes != 70 {
		t.Errorf("RespIPBytes = %d, want 70", flow.log.RespIPBytes)
	}
	if flow.log.ConnState != "S1" {
		t.Errorf("ConnState = %q, want S1 after SYN/SYN-ACK", flow.log.ConnState)
	}
	if !flow.synOrigin || !flow.synAck {
		t.Errorf("TCP handshake flags = synOrigin:%v synAck:%v, want both true", flow.synOrigin, flow.synAck)
	}
}

func TestAddPacketSeparatesProtocols(t *testing.T) {
	tracker := NewFlowTracker()
	srcIP := net.ParseIP("192.0.2.10")
	dstIP := net.ParseIP("198.51.100.20")
	packetTime := time.Now()

	tracker.AddPacket(srcIP, dstIP, 51000, 443, "tcp", 60, packetTime, nil)
	tracker.AddPacket(srcIP, dstIP, 51000, 443, "udp", 80, packetTime, nil)

	if len(tracker.flows) != 2 {
		t.Fatalf("flow count = %d, want 2 for separate TCP and UDP flows", len(tracker.flows))
	}
}

func TestAddPacketIgnoresNilAndLoopbackIPs(t *testing.T) {
	tests := []struct {
		name  string
		srcIP net.IP
		dstIP net.IP
	}{
		{name: "nil source", srcIP: nil, dstIP: net.ParseIP("198.51.100.20")},
		{name: "nil destination", srcIP: net.ParseIP("192.0.2.10"), dstIP: nil},
		{name: "loopback source", srcIP: net.ParseIP("127.0.0.1"), dstIP: net.ParseIP("198.51.100.20")},
		{name: "loopback destination", srcIP: net.ParseIP("192.0.2.10"), dstIP: net.ParseIP("::1")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tracker := NewFlowTracker()
			tracker.AddPacket(tt.srcIP, tt.dstIP, 1000, 2000, "tcp", 100, time.Now(), &TCPFlags{SYN: true})
			if len(tracker.flows) != 0 {
				t.Errorf("flow count = %d, want 0 for invalid or loopback IP", len(tracker.flows))
			}
		})
	}
}

func TestAddPacketUpdatesTimestampsForOutOfOrderPackets(t *testing.T) {
	tracker := NewFlowTracker()
	srcIP := net.ParseIP("192.0.2.10")
	dstIP := net.ParseIP("198.51.100.20")
	base := time.Date(2026, time.December, 17, 10, 0, 0, 0, time.UTC)

	tracker.AddPacket(srcIP, dstIP, 51000, 443, "tcp", 60, base.Add(2*time.Second), nil)
	tracker.AddPacket(dstIP, srcIP, 443, 51000, "tcp", 70, base, nil)

	key := makeFlowKey(
		endpoint{ip: srcIP.String(), port: 51000},
		endpoint{ip: dstIP.String(), port: 443},
		"tcp",
	)
	flow := tracker.flows[key]
	if flow == nil {
		t.Fatal("expected flow to exist")
	}

	if !flow.log.FirstPacketTimestamp.Equal(base) {
		t.Errorf("FirstPacketTimestamp = %s, want %s", flow.log.FirstPacketTimestamp, base)
	}
	if !flow.log.LastPacketTimestamp.Equal(base.Add(2 * time.Second)) {
		t.Errorf("LastPacketTimestamp = %s, want %s", flow.log.LastPacketTimestamp, base.Add(2*time.Second))
	}
	if !flow.lastSeen.Equal(base.Add(2 * time.Second)) {
		t.Errorf("lastSeen = %s, want %s", flow.lastSeen, base.Add(2*time.Second))
	}

	tracker.AddPacket(srcIP, dstIP, 51000, 443, "tcp", 50, base.Add(3*time.Second), nil)
	if !flow.lastSeen.Equal(base.Add(3 * time.Second)) {
		t.Errorf("lastSeen after newer packet = %s, want %s", flow.lastSeen, base.Add(3*time.Second))
	}
	if !flow.log.LastPacketTimestamp.Equal(base.Add(3 * time.Second)) {
		t.Errorf("LastPacketTimestamp after newer packet = %s, want %s", flow.log.LastPacketTimestamp, base.Add(3*time.Second))
	}
}

func TestAddPacketTCPFINAndRSTStates(t *testing.T) {
	originIP := net.ParseIP("192.0.2.10")
	responderIP := net.ParseIP("198.51.100.20")
	start := time.Date(2026, time.December, 17, 10, 0, 0, 0, time.UTC)

	t.Run("origin FIN", func(t *testing.T) {
		tracker := NewFlowTracker()
		tracker.AddPacket(originIP, responderIP, 51000, 443, "tcp", 60, start, &TCPFlags{FIN: true})
		flow := getTestFlow(t, tracker, originIP, responderIP, 51000, 443, "tcp")
		if flow.log.ConnState != "S2" || !flow.finOrigin {
			t.Errorf("origin FIN state = %q, finOrigin = %v; want S2 and true", flow.log.ConnState, flow.finOrigin)
		}
	})

	t.Run("responder FIN", func(t *testing.T) {
		tracker := NewFlowTracker()
		tracker.AddPacket(originIP, responderIP, 51000, 443, "tcp", 60, start, nil)
		tracker.AddPacket(responderIP, originIP, 443, 51000, "tcp", 70, start.Add(time.Second), &TCPFlags{FIN: true})
		flow := getTestFlow(t, tracker, originIP, responderIP, 51000, 443, "tcp")
		if flow.log.ConnState != "S3" || !flow.finResp {
			t.Errorf("responder FIN state = %q, finResp = %v; want S3 and true", flow.log.ConnState, flow.finResp)
		}
	})

	t.Run("both sides FIN", func(t *testing.T) {
		tracker := NewFlowTracker()
		tracker.AddPacket(originIP, responderIP, 51000, 443, "tcp", 60, start, &TCPFlags{FIN: true})
		tracker.AddPacket(responderIP, originIP, 443, 51000, "tcp", 70, start.Add(time.Second), &TCPFlags{FIN: true})
		flow := getTestFlow(t, tracker, originIP, responderIP, 51000, 443, "tcp")
		if flow.log.ConnState != "SF" || !flow.finOrigin || !flow.finResp {
			t.Errorf("both FIN state = %q, finOrigin = %v, finResp = %v; want SF and both flags true", flow.log.ConnState, flow.finOrigin, flow.finResp)
		}
	})

	t.Run("origin RST", func(t *testing.T) {
		tracker := NewFlowTracker()
		tracker.AddPacket(originIP, responderIP, 51000, 443, "tcp", 60, start, &TCPFlags{RST: true})
		flow := getTestFlow(t, tracker, originIP, responderIP, 51000, 443, "tcp")
		if flow.log.ConnState != "RSTOS0" || !flow.rstOrigin {
			t.Errorf("origin RST state = %q, rstOrigin = %v; want RSTOS0 and true", flow.log.ConnState, flow.rstOrigin)
		}
	})

	t.Run("responder RST after SYN", func(t *testing.T) {
		tracker := NewFlowTracker()
		tracker.AddPacket(originIP, responderIP, 51000, 443, "tcp", 60, start, &TCPFlags{SYN: true})
		tracker.AddPacket(responderIP, originIP, 443, 51000, "tcp", 70, start.Add(time.Second), &TCPFlags{RST: true})
		flow := getTestFlow(t, tracker, originIP, responderIP, 51000, 443, "tcp")
		if flow.log.ConnState != "REJ" || !flow.rstResp {
			t.Errorf("responder RST state = %q, rstResp = %v; want REJ and true", flow.log.ConnState, flow.rstResp)
		}
	})
}

func getTestFlow(
	t *testing.T,
	tracker *FlowTracker,
	originIP, responderIP net.IP,
	originPort, responderPort uint16,
	proto string,
) *trackedFlow {
	t.Helper()
	key := makeFlowKey(
		endpoint{ip: originIP.String(), port: originPort},
		endpoint{ip: responderIP.String(), port: responderPort},
		proto,
	)
	flow, ok := tracker.flows[key]
	if !ok {
		t.Fatalf("flow with key %q was not found", key)
	}
	return flow
}

func TestAddPacketUDPConnectionState(t *testing.T) {
	tracker := NewFlowTracker()
	originIP := net.ParseIP("192.0.2.10")
	responderIP := net.ParseIP("198.51.100.20")
	packetTime := time.Now()

	tracker.AddPacket(originIP, responderIP, 53000, 53, "udp", 48, packetTime, nil)
	key := makeFlowKey(
		endpoint{ip: originIP.String(), port: 53000},
		endpoint{ip: responderIP.String(), port: 53},
		"udp",
	)
	if got := tracker.flows[key].log.ConnState; got != "S0" {
		t.Errorf("UDP state without response = %q, want S0", got)
	}

	tracker.AddPacket(responderIP, originIP, 53, 53000, "udp", 72, packetTime.Add(time.Second), nil)
	if got := tracker.flows[key].log.ConnState; got != "SF" {
		t.Errorf("UDP state after response = %q, want SF", got)
	}
}

func TestConnectionState(t *testing.T) {
	tests := []struct {
		name string
		flow trackedFlow
		want string
	}{
		{name: "UDP without response", flow: trackedFlow{log: ltalog.LtaLog{Proto: "udp"}}, want: "S0"},
		{name: "UDP with response", flow: trackedFlow{log: ltalog.LtaLog{Proto: "udp", RespIPBytes: 1}}, want: "SF"},
		{name: "rejected connection", flow: trackedFlow{log: ltalog.LtaLog{Proto: "tcp"}, synOrigin: true, rstResp: true}, want: "REJ"},
		{name: "reset by origin before response", flow: trackedFlow{log: ltalog.LtaLog{Proto: "tcp"}, rstOrigin: true}, want: "RSTOS0"},
		{name: "reset by origin after response", flow: trackedFlow{log: ltalog.LtaLog{Proto: "tcp", RespIPBytes: 10}, rstOrigin: true}, want: "RSTO"},
		{name: "reset by responder", flow: trackedFlow{log: ltalog.LtaLog{Proto: "tcp"}, rstResp: true}, want: "RSTR"},
		{name: "both sides finished", flow: trackedFlow{log: ltalog.LtaLog{Proto: "tcp"}, finOrigin: true, finResp: true}, want: "SF"},
		{name: "origin finished", flow: trackedFlow{log: ltalog.LtaLog{Proto: "tcp"}, finOrigin: true}, want: "S2"},
		{name: "responder finished", flow: trackedFlow{log: ltalog.LtaLog{Proto: "tcp"}, finResp: true}, want: "S3"},
		{name: "SYN-ACK received", flow: trackedFlow{log: ltalog.LtaLog{Proto: "tcp"}, synAck: true}, want: "S1"},
		{name: "SYN sent", flow: trackedFlow{log: ltalog.LtaLog{Proto: "tcp"}, synOrigin: true}, want: "S0"},
		{name: "other TCP state", flow: trackedFlow{log: ltalog.LtaLog{Proto: "tcp"}}, want: "OTH"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := connectionState(&tt.flow); got != tt.want {
				t.Errorf("connectionState() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestExpireByIdleTimeout(t *testing.T) {
	tracker := NewFlowTracker()
	originIP := net.ParseIP("192.0.2.10")
	responderIP := net.ParseIP("198.51.100.20")
	start := time.Date(2026, time.December, 17, 10, 0, 0, 0, time.UTC)
	tracker.AddPacket(originIP, responderIP, 51000, 443, "tcp", 60, start, nil)

	expired := tracker.Expire(start.Add(30*time.Second), 30*time.Second, time.Hour)
	if len(expired) != 1 {
		t.Fatalf("Expire() returned %d logs, want 1 at the idle-timeout boundary", len(expired))
	}
	if expired[0].RespPort != 443 || expired[0].Proto != "tcp" {
		t.Errorf("expired log = %+v, want TCP flow with responder port 443", expired[0])
	}
	if len(tracker.flows) != 0 {
		t.Errorf("flow count after expiration = %d, want 0", len(tracker.flows))
	}
}

func TestExpireByMaxAgeDespiteRecentPackets(t *testing.T) {
	tracker := NewFlowTracker()
	originIP := net.ParseIP("192.0.2.10")
	responderIP := net.ParseIP("198.51.100.20")
	start := time.Date(2026, time.December, 17, 10, 0, 0, 0, time.UTC)

	tracker.AddPacket(originIP, responderIP, 51000, 443, "tcp", 60, start, nil)
	tracker.AddPacket(originIP, responderIP, 51000, 443, "tcp", 60, start.Add(50*time.Second), nil)

	// The flow is still idle for less than 20 seconds, but its total age is 60 seconds.
	expired := tracker.Expire(start.Add(time.Minute), 20*time.Second, time.Minute)
	if len(expired) != 1 {
		t.Fatalf("Expire() returned %d logs, want 1 at the max-age boundary", len(expired))
	}
	if len(tracker.flows) != 0 {
		t.Errorf("flow count after max-age expiration = %d, want 0", len(tracker.flows))
	}
}

func TestExpireKeepsFlowsThatHaveNotTimedOut(t *testing.T) {
	tracker := NewFlowTracker()
	firstIP := net.ParseIP("192.0.2.10")
	secondIP := net.ParseIP("192.0.2.11")
	responderIP := net.ParseIP("198.51.100.20")
	start := time.Date(2026, time.December, 17, 10, 0, 0, 0, time.UTC)

	tracker.AddPacket(firstIP, responderIP, 51000, 443, "tcp", 60, start, nil)
	tracker.AddPacket(secondIP, responderIP, 51001, 443, "tcp", 70, start.Add(20*time.Second), nil)

	expired := tracker.Expire(start.Add(30*time.Second), 20*time.Second, time.Hour)
	if len(expired) != 1 {
		t.Fatalf("Expire() returned %d logs, want only the idle flow", len(expired))
	}
	if len(tracker.flows) != 1 {
		t.Fatalf("remaining flow count = %d, want 1", len(tracker.flows))
	}
	remainingKey := makeFlowKey(
		endpoint{ip: secondIP.String(), port: 51001},
		endpoint{ip: responderIP.String(), port: 443},
		"tcp",
	)
	if _, ok := tracker.flows[remainingKey]; !ok {
		t.Errorf("the recently active flow %q was removed", remainingKey)
	}
}

func TestExpireOnEmptyTracker(t *testing.T) {
	tracker := NewFlowTracker()
	if expired := tracker.Expire(time.Now(), time.Second, time.Minute); len(expired) != 0 {
		t.Errorf("Expire() on empty tracker returned %d logs, want 0", len(expired))
	}
}

func TestFlushAllReturnsAndRemovesEveryFlow(t *testing.T) {
	tracker := NewFlowTracker()
	firstIP := net.ParseIP("192.0.2.10")
	secondIP := net.ParseIP("192.0.2.11")
	responderIP := net.ParseIP("198.51.100.20")
	packetTime := time.Now()
	tracker.AddPacket(firstIP, responderIP, 51000, 443, "tcp", 60, packetTime, nil)
	tracker.AddPacket(secondIP, responderIP, 51001, 80, "udp", 70, packetTime, nil)

	logs := tracker.FlushAll()
	if len(logs) != 2 {
		t.Fatalf("FlushAll() returned %d logs, want 2", len(logs))
	}

	gotFlows := make(map[string]bool, len(logs))
	for _, log := range logs {
		gotFlows[fmt.Sprintf("%s:%d", log.Proto, log.RespPort)] = true
	}
	if !gotFlows["tcp:443"] {
		t.Errorf("FlushAll() result does not contain expected TCP log: %+v", logs)
	}
	if !gotFlows["udp:80"] {
		t.Errorf("FlushAll() result does not contain expected UDP log: %+v", logs)
	}
	if len(tracker.flows) != 0 {
		t.Errorf("flow count after FlushAll() = %d, want 0", len(tracker.flows))
	}

	secondFlush := tracker.FlushAll()
	if len(secondFlush) != 0 {
		t.Errorf("second FlushAll() returned %d logs, want 0", len(secondFlush))
	}
}

func TestMakeFlowKeyIsDirectionIndependentAndProtocolSpecific(t *testing.T) {
	first := endpoint{ip: "192.0.2.10", port: 12345}
	second := endpoint{ip: "198.51.100.20", port: 443}

	forward := makeFlowKey(first, second, "tcp")
	reverse := makeFlowKey(second, first, "tcp")
	udp := makeFlowKey(first, second, "udp")

	if forward != reverse {
		t.Errorf("flow key depends on packet direction: forward %q, reverse %q", forward, reverse)
	}
	if forward == udp {
		t.Errorf("flow key does not distinguish protocols: %q", forward)
	}
}

func TestEndpointKeyFormatsIPv6(t *testing.T) {
	got := (endpoint{ip: "2001:db8::1", port: 443}).key()
	want := "[2001:db8::1]:443"
	if got != want {
		t.Errorf("endpoint key = %q, want %q", got, want)
	}
}

func TestExpireReturnsLogsForAllExpiredFlows(t *testing.T) {
	tracker := NewFlowTracker()
	firstIP := net.ParseIP("192.0.2.10")
	secondIP := net.ParseIP("192.0.2.11")
	responderIP := net.ParseIP("198.51.100.20")
	start := time.Date(2026, time.December, 17, 10, 0, 0, 0, time.UTC)
	tracker.AddPacket(firstIP, responderIP, 51000, 443, "tcp", 60, start, nil)
	tracker.AddPacket(secondIP, responderIP, 51001, 80, "udp", 70, start.Add(time.Second), nil)

	expired := tracker.Expire(start.Add(2*time.Minute), time.Minute, time.Hour)
	if len(expired) != 2 {
		t.Fatalf("Expire() returned %d logs, want 2", len(expired))
	}
	if len(tracker.flows) != 0 {
		t.Errorf("flow count after expiring all flows = %d, want 0", len(tracker.flows))
	}

	gotPorts := make(map[uint64]bool, len(expired))
	for _, log := range expired {
		gotPorts[log.RespPort] = true
	}
	if !gotPorts[443] || !gotPorts[80] {
		t.Errorf("expired responder ports = %v, want ports 80 and 443", gotPorts)
	}
}
