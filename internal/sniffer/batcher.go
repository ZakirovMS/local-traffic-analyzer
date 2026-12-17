package sniffer

import (
	"fmt"
	"time"

	"github.com/ZakirovMS/local-traffic-analyzer/internal/ltalog"
)

const (
	BATCH_SIZE             int           = 512
	MAX_BATCHER_QUEUE_SIZE int           = 1024
	RETRY_INTERVAL         time.Duration = time.Duration(10) * time.Second
)

type Batcher struct {
	send          func([]ltalog.LtaLog) error
	batchSize     int
	flushAfter    time.Duration
	retryInterval time.Duration

	queue       []ltalog.LtaLog
	queuedAt    time.Time
	nextRetryAt time.Time
}

func newBatcher(
	send func([]ltalog.LtaLog) error,
	batchSize int,
	flushAfter time.Duration,
	retryInterval time.Duration,
) *Batcher {
	return &Batcher{
		send:          send,
		batchSize:     batchSize,
		flushAfter:    flushAfter,
		retryInterval: retryInterval,
	}
}

func (b *Batcher) Add(logs []ltalog.LtaLog) error {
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

func (b *Batcher) FlushDue(now time.Time) error {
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

func (b *Batcher) FlushAll() error {
	for len(b.queue) > 0 {
		count := min(len(b.queue), b.batchSize)
		if err := b.sendFirst(count); err != nil {
			return err
		}
	}

	return nil
}

func (b *Batcher) sendFirst(count int) error {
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
