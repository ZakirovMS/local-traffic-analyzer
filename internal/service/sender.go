package service

import (
	"context"
	"fmt"
	"time"

	lta "github.com/ZakirovMS/local-traffic-analyzer/gen/proto/lta/v1"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/ltalog"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func NewLtaLogSender(client lta.LtaServiceClient) func([]ltalog.LtaLog) error {
	return func(logs []ltalog.LtaLog) error {
		request := &lta.SendLtaLogsRequest{LtaLogs: make([]*lta.LtaLog, 0, len(logs))}
		for _, item := range logs {
			request.LtaLogs = append(request.LtaLogs, &lta.LtaLog{
				RespPort:             item.RespPort,
				Proto:                item.Proto,
				ConnState:            item.ConnState,
				OrigPkts:             item.OrigPkts,
				OrigIpBytes:          item.OrigIPBytes,
				RespIpBytes:          item.RespIPBytes,
				FirstPacketTimestamp: timestamppb.New(item.FirstPacketTimestamp),
				LastPacketTimestamp:  timestamppb.New(item.LastPacketTimestamp),
			})
		}

		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()

		_, err := client.SendLtaLogs(ctx, request)
		if err != nil {
			return fmt.Errorf("NewGRPCLogSender: send logs: %w", err)
		}

		return nil
	}
}
