package sniffer

import (
	"net"
	"sort"
	"strconv"
	"time"

	"github.com/ZakirovMS/local-traffic-analyzer/internal/ltalog"
)

type endpoint struct {
	ip   string
	port uint16
}

func (e endpoint) key() string {
	return net.JoinHostPort(e.ip, strconv.FormatUint(uint64(e.port), 10))
}

type trackedFlow struct {
	origin    endpoint
	responder endpoint
	log       ltalog.LtaLog
	lastSeen  time.Time

	synOrigin bool
	synAck    bool
	finOrigin bool
	finResp   bool
	rstOrigin bool
	rstResp   bool
}

type TCPFlags struct {
	SYN bool
	ACK bool
	FIN bool
	RST bool
}

type FlowTracker struct {
	flows map[string]*trackedFlow
}

func NewFlowTracker() *FlowTracker {
	return &FlowTracker{flows: make(map[string]*trackedFlow)}
}

func (t *FlowTracker) AddPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, proto string,
	ipBytes uint64, packetTime time.Time, tcpFlags *TCPFlags,
) {
	if srcIP == nil || dstIP == nil || srcIP.IsLoopback() || dstIP.IsLoopback() {
		return
	}

	src := endpoint{ip: srcIP.String(), port: srcPort}
	dst := endpoint{ip: dstIP.String(), port: dstPort}
	key := makeFlowKey(src, dst, proto)

	f, ok := t.flows[key]
	if !ok {
		f = &trackedFlow{
			origin:    src,
			responder: dst,
			lastSeen:  packetTime,
			log: ltalog.LtaLog{
				RespPort:             uint64(dstPort),
				Proto:                proto,
				ConnState:            "S0",
				FirstPacketTimestamp: packetTime,
				LastPacketTimestamp:  packetTime,
			},
		}
		t.flows[key] = f
	}

	updateFlowTimestamps(f, packetTime)

	if src.key() == f.origin.key() {
		updateOriginStats(f, ipBytes, tcpFlags)
	} else {
		updateResponderStats(f, ipBytes, tcpFlags)
	}

	f.log.ConnState = connectionState(f)
}

func (t *FlowTracker) Expire(now time.Time, idleTimeout, maxAge time.Duration) []ltalog.LtaLog {
	var expired []ltalog.LtaLog
	for key, f := range t.flows {
		if now.Sub(f.lastSeen) >= idleTimeout || now.Sub(f.log.FirstPacketTimestamp) >= maxAge {
			expired = append(expired, f.log)
			delete(t.flows, key)
		}
	}

	return expired
}

func (t *FlowTracker) FlushAll() []ltalog.LtaLog {
	logs := make([]ltalog.LtaLog, 0, len(t.flows))
	for key, f := range t.flows {
		logs = append(logs, f.log)
		delete(t.flows, key)
	}

	return logs
}

func updateFlowTimestamps(f *trackedFlow, packetTime time.Time) {
	if packetTime.After(f.lastSeen) {
		f.lastSeen = packetTime
	}

	if packetTime.Before(f.log.FirstPacketTimestamp) {
		f.log.FirstPacketTimestamp = packetTime
	}

	if packetTime.After(f.log.LastPacketTimestamp) {
		f.log.LastPacketTimestamp = packetTime
	}
}

func updateOriginStats(
	f *trackedFlow,
	ipBytes uint64,
	tcpFlags *TCPFlags,
) {
	f.log.OrigPkts++
	f.log.OrigIPBytes += ipBytes

	if tcpFlags != nil {
		f.synOrigin = f.synOrigin || tcpFlags.SYN
		f.finOrigin = f.finOrigin || tcpFlags.FIN
		f.rstOrigin = f.rstOrigin || tcpFlags.RST
	}
}

func updateResponderStats(
	f *trackedFlow,
	ipBytes uint64,
	tcpFlags *TCPFlags,
) {
	f.log.RespIPBytes += ipBytes

	if tcpFlags != nil {
		f.synAck = f.synAck || (tcpFlags.SYN && tcpFlags.ACK)
		f.finResp = f.finResp || tcpFlags.FIN
		f.rstResp = f.rstResp || tcpFlags.RST
	}
}

//nolint:cyclop // TCP connection state is determined by ordered conditions
func connectionState(f *trackedFlow) string {
	if f.log.Proto == "udp" {
		if f.log.RespIPBytes > 0 {
			return "SF"
		}
		return "S0"
	}

	if f.rstResp && f.synOrigin {
		return "REJ"
	}
	if f.rstOrigin && f.log.RespIPBytes == 0 {
		return "RSTOS0"
	}
	if f.rstOrigin {
		return "RSTO"
	}
	if f.rstResp {
		return "RSTR"
	}
	if f.finOrigin && f.finResp {
		return "SF"
	}
	if f.finOrigin {
		return "S2"
	}
	if f.finResp {
		return "S3"
	}
	if f.synAck {
		return "S1"
	}
	if f.synOrigin {
		return "S0"
	}

	return "OTH"
}

func makeFlowKey(a, b endpoint, proto string) string {
	parts := []string{a.key(), b.key()}
	sort.Strings(parts)
	return proto + "|" + parts[0] + "|" + parts[1]
}
