package sniffer

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ZakirovMS/local-traffic-analyzer/internal/ltalog"
)

func makeTestLogs(ids ...uint64) []ltalog.LtaLog {
	logs := make([]ltalog.LtaLog, len(ids))
	for i, id := range ids {
		logs[i] = ltalog.LtaLog{RespPort: id}
	}

	return logs
}

func logIDs(logs []ltalog.LtaLog) []uint64 {
	ids := make([]uint64, len(logs))
	for i, log := range logs {
		ids[i] = log.RespPort
	}

	return ids
}

func assertLogIDs(t *testing.T, got []ltalog.LtaLog, want ...uint64) {
	t.Helper()

	if gotIDs := logIDs(got); !reflect.DeepEqual(gotIDs, want) {
		t.Fatalf("unexpected log IDs: got %v, want %v", gotIDs, want)
	}
}

func TestNewBatcher(t *testing.T) {
	send := func([]ltalog.LtaLog) error { return nil }
	flushAfter := 5 * time.Second
	retryInterval := 2 * time.Second

	batcher := newBatcher(send, 3, flushAfter, retryInterval)

	if batcher.send == nil {
		t.Fatal("send callback is nil")
	}
	if batcher.batchSize != 3 {
		t.Errorf("batchSize = %d, want 3", batcher.batchSize)
	}
	if batcher.flushAfter != flushAfter {
		t.Errorf("flushAfter = %s, want %s", batcher.flushAfter, flushAfter)
	}
	if batcher.retryInterval != retryInterval {
		t.Errorf("retryInterval = %s, want %s", batcher.retryInterval, retryInterval)
	}
	if len(batcher.queue) != 0 {
		t.Errorf("initial queue length = %d, want 0", len(batcher.queue))
	}
	if !batcher.queuedAt.IsZero() {
		t.Errorf("initial queuedAt = %s, want zero time", batcher.queuedAt)
	}
	if !batcher.nextRetryAt.IsZero() {
		t.Errorf("initial nextRetryAt = %s, want zero time", batcher.nextRetryAt)
	}
}

func TestBatcherAddEmptyDoesNothing(t *testing.T) {
	sendCalls := 0
	batcher := newBatcher(func([]ltalog.LtaLog) error {
		sendCalls++
		return nil
	}, 2, time.Second, time.Second)

	if err := batcher.Add(nil); err != nil {
		t.Fatalf("Add(nil) returned error: %v", err)
	}
	if err := batcher.Add([]ltalog.LtaLog{}); err != nil {
		t.Fatalf("Add(empty slice) returned error: %v", err)
	}

	if sendCalls != 0 {
		t.Errorf("send called %d times, want 0", sendCalls)
	}
	if len(batcher.queue) != 0 {
		t.Errorf("queue length = %d, want 0", len(batcher.queue))
	}
	if !batcher.queuedAt.IsZero() {
		t.Errorf("queuedAt = %s, want zero time", batcher.queuedAt)
	}
}

func TestBatcherAddQueuesIncompleteBatch(t *testing.T) {
	sendCalls := 0
	batcher := newBatcher(func([]ltalog.LtaLog) error {
		sendCalls++
		return nil
	}, 3, time.Minute, time.Second)

	logs := makeTestLogs(1, 2)
	if err := batcher.Add(logs); err != nil {
		t.Fatalf("Add() returned error: %v", err)
	}

	if sendCalls != 0 {
		t.Errorf("send called %d times, want 0", sendCalls)
	}
	assertLogIDs(t, batcher.queue, 1, 2)
	if batcher.queuedAt.IsZero() {
		t.Error("queuedAt was not set when the first log was queued")
	}
}

func TestBatcherAddSendsFullBatchesAndKeepsRemainder(t *testing.T) {
	var sentBatches [][]uint64
	batcher := newBatcher(func(logs []ltalog.LtaLog) error {
		sentBatches = append(sentBatches, logIDs(logs))
		return nil
	}, 2, time.Minute, time.Second)

	if err := batcher.Add(makeTestLogs(1, 2, 3, 4, 5)); err != nil {
		t.Fatalf("Add() returned error: %v", err)
	}

	wantBatches := [][]uint64{{1, 2}, {3, 4}}
	if !reflect.DeepEqual(sentBatches, wantBatches) {
		t.Fatalf("sent batches = %v, want %v", sentBatches, wantBatches)
	}
	assertLogIDs(t, batcher.queue, 5)
	if batcher.queuedAt.IsZero() {
		t.Error("queuedAt was cleared while a remainder was still queued")
	}
	if !batcher.nextRetryAt.IsZero() {
		t.Errorf("nextRetryAt = %s after successful sends, want zero time", batcher.nextRetryAt)
	}
}

func TestBatcherAddFailureKeepsQueueAndSchedulesRetry(t *testing.T) {
	sendErr := errors.New("gRPC unavailable")
	batcher := newBatcher(func([]ltalog.LtaLog) error {
		return sendErr
	}, 2, time.Minute, 5*time.Second)

	err := batcher.Add(makeTestLogs(1, 2, 3))
	if !errors.Is(err, sendErr) {
		t.Fatalf("Add() error = %v, want wrapped %v", err, sendErr)
	}
	if !strings.Contains(err.Error(), "gRPC batch of 2 logs") {
		t.Errorf("unexpected error context: %v", err)
	}

	assertLogIDs(t, batcher.queue, 1, 2, 3)
	if batcher.nextRetryAt.IsZero() {
		t.Error("nextRetryAt was not set after send failure")
	}
	if time.Until(batcher.nextRetryAt) <= 0 {
		t.Error("nextRetryAt is not in the future after send failure")
	}
}

func TestBatcherAddDuringRetryOnlyQueuesLogs(t *testing.T) {
	sendCalls := 0
	batcher := newBatcher(func([]ltalog.LtaLog) error {
		sendCalls++
		return nil
	}, 2, time.Minute, time.Second)
	batcher.queue = makeTestLogs(1)
	batcher.nextRetryAt = time.Now().Add(time.Minute)

	if err := batcher.Add(makeTestLogs(2, 3)); err != nil {
		t.Fatalf("Add() returned error: %v", err)
	}

	if sendCalls != 0 {
		t.Errorf("send called %d times during retry delay, want 0", sendCalls)
	}
	assertLogIDs(t, batcher.queue, 1, 2, 3)
}

func TestBatcherFlushDueWaitsUntilFlushDeadline(t *testing.T) {
	sendCalls := 0
	batcher := newBatcher(func([]ltalog.LtaLog) error {
		sendCalls++
		return nil
	}, 2, 10*time.Second, time.Second)
	batcher.queue = makeTestLogs(1, 2, 3)
	batcher.queuedAt = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)

	beforeDeadline := batcher.queuedAt.Add(10*time.Second - time.Nanosecond)
	if err := batcher.FlushDue(beforeDeadline); err != nil {
		t.Fatalf("FlushDue() before deadline returned error: %v", err)
	}
	if sendCalls != 0 {
		t.Errorf("send called %d times before deadline, want 0", sendCalls)
	}
	assertLogIDs(t, batcher.queue, 1, 2, 3)

	atDeadline := batcher.queuedAt.Add(10 * time.Second)
	if err := batcher.FlushDue(atDeadline); err != nil {
		t.Fatalf("FlushDue() at deadline returned error: %v", err)
	}
	if sendCalls != 1 {
		t.Errorf("send called %d times at deadline, want 1", sendCalls)
	}
	assertLogIDs(t, batcher.queue, 3)
}

func TestBatcherFlushDueRespectsRetryDeadline(t *testing.T) {
	sendCalls := 0
	batcher := newBatcher(func([]ltalog.LtaLog) error {
		sendCalls++
		return nil
	}, 2, time.Second, time.Second)
	batcher.queue = makeTestLogs(1, 2)
	batcher.queuedAt = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	batcher.nextRetryAt = batcher.queuedAt.Add(time.Minute)

	beforeRetry := batcher.nextRetryAt.Add(-time.Nanosecond)
	if err := batcher.FlushDue(beforeRetry); err != nil {
		t.Fatalf("FlushDue() before retry returned error: %v", err)
	}
	if sendCalls != 0 {
		t.Errorf("send called %d times before retry deadline, want 0", sendCalls)
	}

	if err := batcher.FlushDue(batcher.nextRetryAt); err != nil {
		t.Fatalf("FlushDue() at retry deadline returned error: %v", err)
	}
	if sendCalls != 1 {
		t.Errorf("send called %d times at retry deadline, want 1", sendCalls)
	}
	if len(batcher.queue) != 0 {
		t.Errorf("queue length = %d after successful retry, want 0", len(batcher.queue))
	}
	if !batcher.nextRetryAt.IsZero() {
		t.Errorf("nextRetryAt = %s after successful retry, want zero time", batcher.nextRetryAt)
	}
}

func TestBatcherFlushDueFailureKeepsQueueAndReschedulesRetry(t *testing.T) {
	sendErr := errors.New("temporary send error")
	batcher := newBatcher(func([]ltalog.LtaLog) error {
		return sendErr
	}, 2, time.Second, 5*time.Second)
	batcher.queue = makeTestLogs(1)
	batcher.queuedAt = time.Now().Add(-time.Minute)

	if err := batcher.FlushDue(time.Now()); !errors.Is(err, sendErr) {
		t.Fatalf("FlushDue() error = %v, want wrapped %v", err, sendErr)
	}

	assertLogIDs(t, batcher.queue, 1)
	if batcher.nextRetryAt.IsZero() {
		t.Error("nextRetryAt was not set after send failure")
	}
}

func TestBatcherFlushDueEmptyQueueDoesNothing(t *testing.T) {
	sendCalls := 0
	batcher := newBatcher(func([]ltalog.LtaLog) error {
		sendCalls++
		return nil
	}, 2, time.Second, time.Second)

	if err := batcher.FlushDue(time.Now()); err != nil {
		t.Fatalf("FlushDue() returned error: %v", err)
	}
	if sendCalls != 0 {
		t.Errorf("send called %d times for empty queue, want 0", sendCalls)
	}
}

func TestBatcherFlushAllSendsPartialBatchAndResetsQueue(t *testing.T) {
	var sentBatches [][]uint64
	batcher := newBatcher(func(logs []ltalog.LtaLog) error {
		sentBatches = append(sentBatches, logIDs(logs))
		return nil
	}, 3, time.Minute, time.Second)
	batcher.queue = makeTestLogs(1, 2)
	batcher.queuedAt = time.Now()

	if err := batcher.FlushAll(); err != nil {
		t.Fatalf("FlushAll() returned error: %v", err)
	}

	wantBatches := [][]uint64{{1, 2}}
	if !reflect.DeepEqual(sentBatches, wantBatches) {
		t.Fatalf("sent batches = %v, want %v", sentBatches, wantBatches)
	}
	if len(batcher.queue) != 0 {
		t.Errorf("queue length = %d after FlushAll(), want 0", len(batcher.queue))
	}
	if !batcher.queuedAt.IsZero() {
		t.Errorf("queuedAt = %s after emptying queue, want zero time", batcher.queuedAt)
	}
}

func TestBatcherFlushAllSendsEveryBatch(t *testing.T) {
	var sentBatches [][]uint64
	batcher := newBatcher(func(logs []ltalog.LtaLog) error {
		sentBatches = append(sentBatches, logIDs(logs))
		return nil
	}, 2, time.Minute, time.Second)
	batcher.queue = makeTestLogs(1, 2, 3, 4, 5)
	batcher.queuedAt = time.Now()

	if err := batcher.FlushAll(); err != nil {
		t.Fatalf("FlushAll() returned error: %v", err)
	}

	wantBatches := [][]uint64{{1, 2}, {3, 4}, {5}}
	if !reflect.DeepEqual(sentBatches, wantBatches) {
		t.Fatalf("sent batches = %v, want %v", sentBatches, wantBatches)
	}
	if len(batcher.queue) != 0 {
		t.Errorf("queue length = %d after FlushAll(), want 0", len(batcher.queue))
	}
	if !batcher.queuedAt.IsZero() {
		t.Errorf("queuedAt = %s after emptying queue, want zero time", batcher.queuedAt)
	}
}

func TestBatcherFlushAllStopsOnErrorAndKeepsUnsentLogs(t *testing.T) {
	sendErr := errors.New("storage unavailable")
	sendCalls := 0
	batcher := newBatcher(func([]ltalog.LtaLog) error {
		sendCalls++
		if sendCalls == 2 {
			return sendErr
		}
		return nil
	}, 2, time.Minute, time.Second)
	batcher.queue = makeTestLogs(1, 2, 3, 4, 5)
	batcher.queuedAt = time.Now()

	err := batcher.FlushAll()
	if !errors.Is(err, sendErr) {
		t.Fatalf("FlushAll() error = %v, want wrapped %v", err, sendErr)
	}
	if sendCalls != 2 {
		t.Errorf("send called %d times, want 2", sendCalls)
	}
	assertLogIDs(t, batcher.queue, 3, 4, 5)
	if batcher.nextRetryAt.IsZero() {
		t.Error("nextRetryAt was not set after send failure")
	}
}

func TestBatcherSendFirstRejectsInvalidBatchLength(t *testing.T) {
	batcher := newBatcher(func([]ltalog.LtaLog) error { return nil }, 2, time.Second, time.Second)
	batcher.queue = makeTestLogs(1, 2)

	for _, count := range []int{0, -1, 3} {
		t.Run(fmt.Sprintf("count_%d", count), func(t *testing.T) {
			if err := batcher.sendFirst(count); err == nil {
				t.Errorf("sendFirst(%d) returned nil error, want validation error", count)
			}
		})
	}
}
