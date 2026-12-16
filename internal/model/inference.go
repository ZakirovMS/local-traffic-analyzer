package model

import (
	"fmt"

	"github.com/ZakirovMS/local-traffic-analyzer/internal/ltalog"
)

const (
	MODEL_BATCH_SIZE   = 512
	MODEL_SEQUENCE_LEN = 59
)

type Prediction struct {
	MaliciousProbability float32
	BenignProbability    float32
}

func FormatSentence(item ltalog.LtaLog) string {
	return fmt.Sprintf(
		"response port is %d. "+
			"transport protocol is %s. "+
			"connection state is %s. "+
			"number of packets sent by the origin is %d. "+
			"number of IP level bytes sent by the originator is %d. "+
			"number of IP level bytes sent by the responder is %d.",
		item.RespPort,
		item.Proto,
		item.ConnState,
		item.OrigPkts,
		item.OrigIPBytes,
		item.RespIPBytes,
	)
}
