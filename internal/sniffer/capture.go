package sniffer

import (
	"context"
	"errors"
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
		return "",
			fmt.Errorf("SelectInterface: enumerate capture interfaces: %w", err)
	}

	if requestedName != "" {
		return selectNamedInterface(devices, requestedName, requestedType)
	}

	return selectAutomaticInterface(devices, requestedType)
}

const (
	BATCH_SIZE             int           = 512
	MAX_BATCHER_QUEUE_SIZE int           = 1024
	RETRY_INTERVAL         time.Duration = time.Duration(10) * time.Second
)

func Capture(
	ctx context.Context,
	device string,
	cfg config.CaptureConfig,
	onLog func([]ltalog.LtaLog) error,
) error {
	handle, err := openCaptureHandle(device, cfg)
	if err != nil {
		return err
	}
	defer handle.Close()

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
		RETRY_INTERVAL,
	)

	for {
		select {
		case packet, ok := <-packets:
			if err := handlePacket(packet, ok, tracker); err != nil {
				return err
			}

		case now := <-ticker.C:
			if err := flushExpiredFlows(now, cfg, tracker, batcher); err != nil {
				return err
			}

		case <-ctx.Done():
			return flushRemainingFlows(tracker, batcher)
		}
	}
}

func selectNamedInterface(
	devices []pcap.Interface,
	requestedName, requestedType string,
) (string, error) {
	for _, dev := range devices {
		if dev.Name != requestedName {
			continue
		}

		if isLoopbackDevice(dev) {
			return "", fmt.Errorf(
				"selectNamedInterface: interface %q is loopback",
				requestedName,
			)
		}

		foundType := classifyDevice(dev)
		if foundType != "unknown" && foundType != requestedType {
			return "", fmt.Errorf(
				"selectNamedInterface: interface %q looks like %s, but capture.type is %s",
				requestedName,
				foundType,
				requestedType,
			)
		}

		return dev.Name, nil
	}

	return "", fmt.Errorf(
		"selectNamedInterface: capture interface %q was not found",
		requestedName,
	)
}

func selectAutomaticInterface(
	devices []pcap.Interface,
	requestedType string,
) (string, error) {
	for _, dev := range devices {
		if isLoopbackDevice(dev) {
			continue
		}

		if classifyDevice(dev) == requestedType &&
			hasNonLoopbackAddress(dev) {
			return dev.Name, nil
		}
	}

	return "", fmt.Errorf(
		"selectAutomaticInterface: no %s interface found automatically",
		requestedType,
	)
}

func classifyDevice(dev pcap.Interface) string {
	value := strings.ToLower(dev.Name + " " + dev.Description)

	wifiHints := []string{
		"wifi", "wi-fi", "wireless", "wlan",
		"wlp", "wlo", "wlx", "802.11",
	}
	for _, hint := range wifiHints {
		if strings.Contains(value, hint) {
			return "wifi"
		}
	}

	ethernetHints := []string{
		"ethernet", "gigabit", "gbe", "wired", "lan", "enp",
		"eno", "ens", "enx", "eth", "local area connection",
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

func openCaptureHandle(
	device string,
	cfg config.CaptureConfig,
) (*pcap.Handle, error) {
	handle, err := pcap.OpenLive(
		device,
		cfg.Snaplen,
		cfg.Promiscuous,
		time.Duration(cfg.PacketTimeoutMs)*time.Millisecond,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"openCaptureHandle: open interface %q: %w",
			device,
			err,
		)
	}

	if err := handle.SetBPFFilter("tcp or udp"); err != nil {
		handle.Close()

		return nil, fmt.Errorf(
			"openCaptureHandle: set BPF filter: %w",
			err,
		)
	}

	return handle, nil
}

func handlePacket(
	packet gopacket.Packet,
	ok bool,
	tracker *FlowTracker,
) error {
	if !ok {
		return errors.New("handlePacket: packet source closed")
	}

	if packet == nil || packet.ErrorLayer() != nil {
		return nil
	}

	processPacket(packet, tracker)

	return nil
}

func flushExpiredFlows(
	now time.Time,
	cfg config.CaptureConfig,
	tracker *FlowTracker,
	batcher *grpcBatcher,
) error {
	expired := tracker.Expire(
		now,
		time.Duration(cfg.FlowIdleTimeoutSeconds)*time.Second,
		time.Duration(cfg.FlowMaxAgeSeconds)*time.Second,
	)

	if err := batcher.Add(expired); err != nil {
		log.Printf("send full batch failed (queued for retry): %v", err)
	}

	if err := batcher.FlushDue(time.Now()); err != nil {
		log.Printf("send partial batch failed (queued for retry): %v", err)
	}

	if len(batcher.queue) > MAX_BATCHER_QUEUE_SIZE {
		return errors.New("flushExpiredFlows: maximum batcher queue size exceeded")
	}

	return nil
}

func flushRemainingFlows(
	tracker *FlowTracker,
	batcher *grpcBatcher,
) error {
	if err := batcher.Add(tracker.FlushAll()); err != nil {
		return fmt.Errorf("flushRemainingFlows: enqueue remaining flows: %w", err)
	}

	if err := batcher.FlushAll(); err != nil {
		return fmt.Errorf("flushRemainingFlows: flush pending flows on shutdown: %w", err)
	}

	return nil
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
		flags := &TCPFlags{
			SYN: transport.SYN,
			ACK: transport.ACK,
			FIN: transport.FIN,
			RST: transport.RST,
		}
		tracker.AddPacket(
			srcIP,
			dstIP,
			uint16(transport.SrcPort),
			uint16(transport.DstPort),
			"tcp",
			ipBytes,
			packetTime,
			flags,
		)
	case *layers.UDP:
		tracker.AddPacket(
			srcIP,
			dstIP,
			uint16(transport.SrcPort),
			uint16(transport.DstPort),
			"udp",
			ipBytes,
			packetTime,
			nil,
		)
	}
}
