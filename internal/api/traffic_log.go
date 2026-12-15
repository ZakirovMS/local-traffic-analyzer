package api

import "time"

type TrafficLog struct {
	ID                   string    `json:"id"`
	FirstPacketTimestamp time.Time `json:"first_packet_timestamp"`
	LastPacketTimestamp  time.Time `json:"last_packet_timestamp"`
	RespPort             uint64    `json:"resp_port"`
	Proto                string    `json:"proto"`
	ConnState            string    `json:"conn_state"`
	OrigPkts             uint64    `json:"orig_pkts"`
	OrigIPBytes          uint64    `json:"orig_ip_bytes"`
	RespIPBytes          uint64    `json:"resp_ip_bytes"`
	MaliciousProbability float32   `json:"malicious_probability"`
	BenignProbability    float32   `json:"benign_probability"`
}
