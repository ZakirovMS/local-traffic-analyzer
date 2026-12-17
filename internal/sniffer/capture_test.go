package sniffer

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/ZakirovMS/local-traffic-analyzer/internal/config"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/ltalog"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

func TestClassifyDevice(t *testing.T) {
	tests := []struct {
		name string
		dev  pcap.Interface
		want string
	}{
		{"wifi by name", pcap.Interface{Name: "wlp"}, "wifi"},
		{"wifi by description", pcap.Interface{Name: "net0", Description: "Intel Wireless Adapter"}, "wifi"},
		{"wifi case insensitive", pcap.Interface{Name: "Wi-Fi"}, "wifi"},
		{"ethernet by name", pcap.Interface{Name: "enp"}, "ethernet"},
		{"ethernet by description", pcap.Interface{Name: "net0", Description: "Gigabit Ethernet"}, "ethernet"},
		{"unknown", pcap.Interface{Name: "tun0", Description: "VPN"}, "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := classifyDevice(tt.dev); got != tt.want {
				t.Fatalf("classifyDevice() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestHasNonLoopbackAddress(t *testing.T) {
	tests := []struct {
		name  string
		addrs []net.IP
		want  bool
	}{
		{"public IPv4", []net.IP{net.ParseIP("192.0.2.10")}, true},
		{"IPv6", []net.IP{net.ParseIP("2001:db8::1")}, true},
		{"loopback only", []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}, false},
		{"unspecified only", []net.IP{net.IPv4zero, net.IPv6zero}, false},
		{"nil address", []net.IP{nil}, false},
		{"empty", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dev := pcap.Interface{}
			for _, ip := range tt.addrs {
				dev.Addresses = append(dev.Addresses, pcap.InterfaceAddress{IP: ip})
			}
			if got := hasNonLoopbackAddress(dev); got != tt.want {
				t.Fatalf("hasNonLoopbackAddress() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIsLoopbackDevice(t *testing.T) {
	tests := []struct {
		name string
		dev  pcap.Interface
		want bool
	}{
		{"lo name", pcap.Interface{Name: "lo"}, true},
		{"loopback description", pcap.Interface{Name: "adapter0", Description: "Loopback capture"}, true},
		{"only loopback addresses", pcap.Interface{Name: "test0", Addresses: []pcap.InterfaceAddress{{IP: net.ParseIP("127.0.0.1")}}}, true},
		{"normal address", pcap.Interface{Name: "test0", Addresses: []pcap.InterfaceAddress{{IP: net.ParseIP("192.0.2.1")}}}, false},
		{"no addresses", pcap.Interface{Name: "test-interface-without-address"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isLoopbackDevice(tt.dev); got != tt.want {
				t.Fatalf("isLoopbackDevice() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSelectAutomaticInterface(t *testing.T) {
	devices := []pcap.Interface{
		{Name: "lo", Description: "Loopback", Addresses: []pcap.InterfaceAddress{{IP: net.ParseIP("127.0.0.1")}}},
		{Name: "wlp", Description: "Wireless", Addresses: []pcap.InterfaceAddress{{IP: net.ParseIP("192.0.2.2")}}},
		{Name: "enp", Description: "Ethernet", Addresses: []pcap.InterfaceAddress{{IP: net.ParseIP("192.0.2.3")}}},
		{Name: "wlan1", Description: "Wireless without address"},
	}

	tests := []struct {
		name, requestedType, want string
		wantErr                   bool
	}{
		{"first matching wifi", "wifi", "wlp", false},
		{"first matching ethernet", "ethernet", "enp", false},
		{"no matching type", "bluetooth", "", true},
		{"matching device without address ignored", "unknown", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := selectAutomaticInterface(devices, tt.requestedType)
			if (err != nil) != tt.wantErr {
				t.Fatalf("selectAutomaticInterface() error = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Fatalf("selectAutomaticInterface() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestHandlePacket(t *testing.T) {
	tracker := NewFlowTracker()

	if err := handlePacket(nil, false, tracker); err == nil {
		t.Fatal("handlePacket(nil, false) expected an error")
	}
	if err := handlePacket(nil, true, tracker); err != nil {
		t.Fatalf("handlePacket(nil, true) error = %v, want nil", err)
	}

	packetWithError := gopacket.NewPacket([]byte{0x01}, layers.LayerTypeIPv4, gopacket.Default)
	if err := handlePacket(packetWithError, true, tracker); err != nil {
		t.Fatalf("handlePacket(packet with decode error) error = %v, want nil", err)
	}
	if len(tracker.flows) != 0 {
		t.Fatalf("invalid packets must not create flows, got %d", len(tracker.flows))
	}
}

func makeTestPacket(t *testing.T, srcIP, dstIP string, transport gopacket.SerializableLayer) gopacket.Packet {
	t.Helper()

	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0, 1, 2, 3, 4, 5},
		DstMAC:       net.HardwareAddr{6, 7, 8, 9, 10, 11},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP,
		SrcIP: net.ParseIP(srcIP).To4(), DstIP: net.ParseIP(dstIP).To4(),
	}
	switch layer := transport.(type) {
	case *layers.UDP:
		ip.Protocol = layers.IPProtocolUDP
		if err := layer.SetNetworkLayerForChecksum(ip); err != nil {
			t.Fatalf("SetNetworkLayerForChecksum() error = %v", err)
		}
	case *layers.TCP:
		if err := layer.SetNetworkLayerForChecksum(ip); err != nil {
			t.Fatalf("SetNetworkLayerForChecksum() error = %v", err)
		}
	}

	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, transport); err != nil {
		t.Fatalf("SerializeLayers() error = %v", err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

func TestProcessPacketTCP(t *testing.T) {
	tracker := NewFlowTracker()
	packet := makeTestPacket(t, "192.0.2.10", "198.51.100.20", &layers.TCP{
		SrcPort: 12345, DstPort: 443, SYN: true,
	})
	processPacket(packet, tracker)

	if len(tracker.flows) != 1 {
		t.Fatalf("got %d flows, want 1", len(tracker.flows))
	}
	for _, flow := range tracker.flows {
		if flow.log.Proto != "tcp" || flow.log.RespPort != 443 || flow.log.OrigPkts != 1 {
			t.Errorf("unexpected TCP flow log: %+v", flow.log)
		}
		if flow.log.ConnState != "S0" {
			t.Errorf("ConnState = %q, want S0", flow.log.ConnState)
		}
	}
}

func TestProcessPacketUDP(t *testing.T) {
	tracker := NewFlowTracker()
	packet := makeTestPacket(t, "192.0.2.10", "198.51.100.20", &layers.UDP{
		SrcPort: 53000, DstPort: 53,
	})
	processPacket(packet, tracker)

	if len(tracker.flows) != 1 {
		t.Fatalf("got %d flows, want 1", len(tracker.flows))
	}
	for _, flow := range tracker.flows {
		if flow.log.Proto != "udp" || flow.log.RespPort != 53 || flow.log.OrigPkts != 1 {
			t.Errorf("unexpected UDP flow log: %+v", flow.log)
		}
	}
}

func TestProcessPacketIgnoresUnsupportedAndLoopbackPackets(t *testing.T) {
	tests := []struct {
		name   string
		packet gopacket.Packet
	}{
		{"loopback source", makeTestPacket(t, "127.0.0.1", "198.51.100.20", &layers.TCP{SrcPort: 1000, DstPort: 80, SYN: true})},
		{"loopback destination", makeTestPacket(t, "192.0.2.10", "127.0.0.1", &layers.TCP{SrcPort: 1000, DstPort: 80, SYN: true})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tracker := NewFlowTracker()
			processPacket(tt.packet, tracker)
			if len(tracker.flows) != 0 {
				t.Fatalf("got %d flows, want 0", len(tracker.flows))
			}
		})
	}

	tracker := NewFlowTracker()
	processPacket(gopacket.NewPacket([]byte{0}, layers.LayerTypeEthernet, gopacket.Default), tracker)
	if len(tracker.flows) != 0 {
		t.Fatalf("unsupported packet created %d flows", len(tracker.flows))
	}
}

func TestFlushExpiredFlowsQueueLimit(t *testing.T) {
	tracker := NewFlowTracker()
	batcher := newBatcher(func([]ltalog.LtaLog) error { return errors.New("temporary failure") }, MAX_BATCHER_QUEUE_SIZE+1, time.Hour, time.Second)
	batcher.queue = make([]ltalog.LtaLog, MAX_BATCHER_QUEUE_SIZE+1)

	err := flushExpiredFlows(time.Now(), config.CaptureConfig{}, tracker, batcher)
	if err == nil || !strings.Contains(err.Error(), "maximum batcher queue size exceeded") {
		t.Fatalf("flushExpiredFlows() error = %v, want queue size error", err)
	}
}

func TestFlushRemainingFlows(t *testing.T) {
	tracker := NewFlowTracker()
	tracker.AddPacket(net.ParseIP("192.0.2.1"), net.ParseIP("198.51.100.1"), 1000, 80, "tcp", 60, time.Now(), &TCPFlags{SYN: true})

	var sent [][]ltalog.LtaLog
	batcher := newBatcher(func(logs []ltalog.LtaLog) error {
		copyOfBatch := append([]ltalog.LtaLog(nil), logs...)
		sent = append(sent, copyOfBatch)
		return nil
	}, 1, time.Hour, time.Second)

	if err := flushRemainingFlows(tracker, batcher); err != nil {
		t.Fatalf("flushRemainingFlows() error = %v", err)
	}
	if len(tracker.flows) != 0 {
		t.Fatalf("tracker still contains %d flows", len(tracker.flows))
	}
	if len(sent) != 1 || len(sent[0]) != 1 {
		t.Fatalf("sent batches = %d, want one batch with one log", len(sent))
	}
}

func TestFlushRemainingFlowsReturnsSendError(t *testing.T) {
	sendErr := errors.New("sender unavailable")
	tracker := NewFlowTracker()
	tracker.AddPacket(net.ParseIP("192.0.2.1"), net.ParseIP("198.51.100.1"), 1000, 80, "tcp", 60, time.Now(), &TCPFlags{SYN: true})
	batcher := newBatcher(func([]ltalog.LtaLog) error { return sendErr }, 10, time.Hour, time.Second)

	err := flushRemainingFlows(tracker, batcher)
	if !errors.Is(err, sendErr) {
		t.Fatalf("flushRemainingFlows() error = %v, want wrapped %v", err, sendErr)
	}
}
