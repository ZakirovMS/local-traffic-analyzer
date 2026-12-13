package sniffer

import (
	"context"
	"fmt"
	"log"
	"net"
	"strings"
	"time"

	"github.com/ZakirovMS/local-traffic-analyzer/internal/config"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/ltalog"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

func SelectInterface(requestedName, requestedType string) (string, error) {
	devices, err := pcap.FindAllDevs()
	if err != nil {
		return "", fmt.Errorf("SelectInterface: enumerate capture interfaces: %w", err)
	}

	if requestedName != "" {
		for _, dev := range devices {
			if dev.Name != requestedName {
				continue
			}
			if isLoopbackDevice(dev) {
				return "", fmt.Errorf("SelectInterface: interface %q is loopback", requestedName)
			}
			foundType := classifyDevice(dev)
			if foundType != "unknown" && foundType != requestedType {
				return "", fmt.Errorf("SelectInterface: interface %q looks like %s, but capture.type is %s", requestedName, foundType, requestedType)
			}

			return dev.Name, nil
		}

		return "", fmt.Errorf("SelectInterface: capture interface %q was not found", requestedName)
	}

	for _, dev := range devices {
		if isLoopbackDevice(dev) {
			continue
		}
		if classifyDevice(dev) == requestedType && hasNonLoopbackAddress(dev) {
			return dev.Name, nil
		}
	}

	return "", fmt.Errorf("SelectInterface: no %s interface found automatically", requestedType)
}

func Capture(
	ctx context.Context,
	device string,
	cfg config.CaptureConfig,
	onLog func([]ltalog.LtaLog) error,
) error {
	const (
		BATCH_SIZE             int = 512
		MAX_BATCHER_QUEUE_SIZE int = 1024
		RETRY_INTERVAL         int = 10
	)

	handle, err := pcap.OpenLive(
		device,
		cfg.Snaplen,
		cfg.Promiscuous,
		time.Duration(cfg.PacketTimeoutMs)*time.Millisecond,
	)
	if err != nil {
		return fmt.Errorf("Capture: open interface %q: %w", device, err)
	}
	defer handle.Close()

	if err := handle.SetBPFFilter("tcp or udp"); err != nil {
		return fmt.Errorf("Capture: set BPF filter: %w", err)
	}

	log.Printf("capturing on %s (%s)", device, cfg.InterfaceType)
	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	packetSource.DecodeOptions = gopacket.DecodeOptions{Lazy: true, NoCopy: true}
	packets := packetSource.Packets()
	tracker := NewFlowTracker()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	batcher := newGRPCBatcher(
		onLog,
		BATCH_SIZE,
		time.Duration(cfg.BatchSendIntervalSeconds)*time.Second,
		time.Duration(RETRY_INTERVAL)*time.Second,
	)

	for {
		select {
		case packet, ok := <-packets:
			if !ok {
				return fmt.Errorf("Capture: packet source closed")
			}
			if packet == nil {
				continue
			}
			if packet.ErrorLayer() != nil {
				continue
			}
			processPacket(packet, tracker)
		case now := <-ticker.C:
			err := batcher.Add(tracker.Expire(
				now,
				time.Duration(cfg.FlowIdleTimeoutSeconds)*time.Second,
				time.Duration(cfg.FlowMaxAgeSeconds)*time.Second,
			))
			if err != nil {
				log.Printf("send full batch failed (queued for retry): %v", err)
			}
			if err := batcher.FlushDue(time.Now()); err != nil {
				log.Printf("send partial batch failed (queued for retry): %v", err)
			}

			if len(batcher.queue) > MAX_BATCHER_QUEUE_SIZE {
				return fmt.Errorf("Capture: maximum batcher queue size exceeded")
			}
		case <-ctx.Done():
			if err := batcher.Add(tracker.FlushAll()); err != nil {
				return fmt.Errorf("Capture: enqueue remaining flows: %w", err)
			}
			if err := batcher.FlushAll(); err != nil {
				return fmt.Errorf("Capture: flush pending flows on shutdown: %w", err)
			}

			return nil
		}
	}
}

func classifyDevice(dev pcap.Interface) string {
	value := strings.ToLower(dev.Name + " " + dev.Description)
	wifiHints := []string{"wifi", "wi-fi", "wireless", "wlan", "wlp", "wlo", "wlx", "802.11"}
	for _, hint := range wifiHints {
		if strings.Contains(value, hint) {
			return "wifi"
		}
	}
	ethernetHints := []string{
		"ethernet",
		"gigabit",
		"gbe",
		"wired",
		"lan",
		"enp",
		"eno",
		"ens",
		"enx",
		"eth",
		"local area connection",
	}
	for _, hint := range ethernetHints {
		if strings.Contains(value, hint) {
			return "ethernet"
		}
	}

	return "unknown"
}

func isLoopbackDevice(dev pcap.Interface) bool {
	value := strings.ToLower(dev.Name + " " + dev.Description)
	if dev.Name == "lo" || strings.Contains(value, "loopback") {
		return true
	}
	if iface, err := net.InterfaceByName(dev.Name); err == nil && iface.Flags&net.FlagLoopback != 0 {
		return true
	}

	return len(dev.Addresses) > 0 && !hasNonLoopbackAddress(dev)
}

func hasNonLoopbackAddress(dev pcap.Interface) bool {
	for _, addr := range dev.Addresses {
		if addr.IP != nil && !addr.IP.IsLoopback() && !addr.IP.IsUnspecified() {
			return true
		}
	}

	return false
}

func processPacket(packet gopacket.Packet, tracker *FlowTracker) {
	network := packet.NetworkLayer()
	if network == nil {
		return
	}

	var srcIP, dstIP net.IP
	switch ip := network.(type) {
	case *layers.IPv4:
		srcIP, dstIP = ip.SrcIP, ip.DstIP
	case *layers.IPv6:
		srcIP, dstIP = ip.SrcIP, ip.DstIP
	default:
		return
	}
	if srcIP.IsLoopback() || dstIP.IsLoopback() {
		return
	}
	ipBytes := uint64(len(network.LayerContents()) + len(network.LayerPayload()))
	packetTime := packet.Metadata().Timestamp
	if packetTime.IsZero() {
		packetTime = time.Now()
	}

	switch transport := packet.TransportLayer().(type) {
	case *layers.TCP:
		flags := &TCPFlags{SYN: transport.SYN, ACK: transport.ACK, FIN: transport.FIN, RST: transport.RST}
		tracker.AddPacket(srcIP, dstIP, uint16(transport.SrcPort), uint16(transport.DstPort), "tcp", ipBytes, packetTime, flags)
	case *layers.UDP:
		tracker.AddPacket(srcIP, dstIP, uint16(transport.SrcPort), uint16(transport.DstPort), "udp", ipBytes, packetTime, nil)
	}
}
