package ltalog

import "time"

type LtaLog struct {
	RespPort    uint64
	Proto       string
	ConnState   string
	OrigPkts    uint64
	OrigIPBytes uint64
	RespIPBytes uint64

	FirstPacketTimestamp time.Time
	LastPacketTimestamp  time.Time
}
