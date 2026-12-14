package sniffer

import (
	"context"
	"fmt"
	"time"

	lta "github.com/ZakirovMS/local-traffic-analyzer/gen/proto/lta/v1"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/ltalog"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type grpcBatcher struct {
	send          func([]ltalog.LtaLog) error
	batchSize     int
	flushAfter    time.Duration
	retryInterval time.Duration

	queue       []ltalog.LtaLog
	queuedAt    time.Time
	nextRetryAt time.Time
}

func newGRPCBatcher(
	send func([]ltalog.LtaLog) error,
	batchSize int,
	flushAfter time.Duration,
	retryInterval time.Duration,
) *grpcBatcher {
	return &grpcBatcher{
		send:          send,
		batchSize:     batchSize,
		flushAfter:    flushAfter,
		retryInterval: retryInterval,
	}
}

func (b *grpcBatcher) Add(logs []ltalog.LtaLog) error {
	if len(logs) == 0 {
		return nil
	}
	if len(b.queue) == 0 {
		b.queuedAt = time.Now()
	}

	b.queue = append(b.queue, logs...)

	if !b.nextRetryAt.IsZero() {
		return nil
	}

	for len(b.queue) >= b.batchSize {
		if err := b.sendFirst(b.batchSize); err != nil {
			return err
		}
	}

	return nil
}

func (b *grpcBatcher) FlushDue(now time.Time) error {
	if len(b.queue) == 0 {
		return nil
	}

	if (!b.nextRetryAt.IsZero() && now.Before(b.nextRetryAt)) ||
		(b.nextRetryAt.IsZero() && now.Sub(b.queuedAt) < b.flushAfter) {
		return nil
	}

	count := min(len(b.queue), b.batchSize)

	return b.sendFirst(count)
}

func (b *grpcBatcher) FlushAll() error {
	for len(b.queue) > 0 {
		count := min(len(b.queue), b.batchSize)
		return b.sendFirst(count)
	}

	return nil
}

func (b *grpcBatcher) sendFirst(count int) error {
	if count <= 0 || count > len(b.queue) {
		return fmt.Errorf("sendFirst: invalid batch length %d", count)
	}

	batch := append([]ltalog.LtaLog(nil), b.queue[:count]...)

	if err := b.send(batch); err != nil {
		b.nextRetryAt = time.Now().Add(b.retryInterval)

		return fmt.Errorf(
			"sendFirst: gRPC batch of %d logs: %w",
			count,
			err,
		)
	}

	b.queue = b.queue[count:]
	b.nextRetryAt = time.Time{}

	if len(b.queue) == 0 {
		b.queuedAt = time.Time{}
	}

	return nil
}

func NewGRPCLogSender(client lta.LtaServiceClient) func([]ltalog.LtaLog) error {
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

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		_, err := client.SendLtaLogs(ctx, request)

		return fmt.Errorf("NewGRPCLogSender: %w", err)
	}
}
