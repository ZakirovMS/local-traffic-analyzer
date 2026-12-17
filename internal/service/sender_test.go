package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	lta "github.com/ZakirovMS/local-traffic-analyzer/gen/proto/lta/v1"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/ltalog"
	"google.golang.org/grpc"
)

type senderTestClient struct {
	ctx          context.Context
	request      *lta.SendLtaLogsRequest
	response     *lta.SendLtaLogsResponse
	err          error
	calls        int
	opts         []grpc.CallOption
	ctxErrAtCall error
	calledAt     time.Time
}

func (c *senderTestClient) SendLtaLogs(
	ctx context.Context,
	request *lta.SendLtaLogsRequest,
	opts ...grpc.CallOption,
) (*lta.SendLtaLogsResponse, error) {
	c.calls++
	c.ctx = ctx
	c.ctxErrAtCall = ctx.Err()
	c.calledAt = time.Now()
	c.request = request

	return c.response, c.err
}

func TestNewLtaLogSenderMapsAllFields(t *testing.T) {
	first := time.Date(2026, time.December, 15, 10, 20, 30, 123456789, time.FixedZone("UTC+3", 3*60*60))
	last := time.Date(2026, time.December, 15, 10, 21, 45, 987654321, time.FixedZone("UTC+3", 3*60*60))
	input := []ltalog.LtaLog{{
		RespPort:             443,
		Proto:                "tcp",
		ConnState:            "SF",
		OrigPkts:             12,
		OrigIPBytes:          2048,
		RespIPBytes:          4096,
		FirstPacketTimestamp: first,
		LastPacketTimestamp:  last,
	}}
	client := &senderTestClient{response: &lta.SendLtaLogsResponse{}}

	if err := NewLtaLogSender(client)(input); err != nil {
		t.Fatalf("sender() returned error: %v", err)
	}

	if client.calls != 1 {
		t.Fatalf("SendLtaLogs() calls = %d, want 1", client.calls)
	}
	if client.request == nil {
		t.Fatal("request is nil")
	}
	if len(client.request.GetLtaLogs()) != 1 {
		t.Fatalf("request contains %d logs, want 1", len(client.request.GetLtaLogs()))
	}

	got := client.request.GetLtaLogs()[0]
	if got.GetRespPort() != 443 {
		t.Errorf("RespPort = %d, want 443", got.GetRespPort())
	}
	if got.GetProto() != "tcp" {
		t.Errorf("Proto = %q, want %q", got.GetProto(), "tcp")
	}
	if got.GetConnState() != "SF" {
		t.Errorf("ConnState = %q, want %q", got.GetConnState(), "SF")
	}
	if got.GetOrigPkts() != 12 {
		t.Errorf("OrigPkts = %d, want 12", got.GetOrigPkts())
	}
	if got.GetOrigIpBytes() != 2048 {
		t.Errorf("OrigIpBytes = %d, want 2048", got.GetOrigIpBytes())
	}
	if got.GetRespIpBytes() != 4096 {
		t.Errorf("RespIpBytes = %d, want 4096", got.GetRespIpBytes())
	}
	if got.GetFirstPacketTimestamp() == nil || !got.GetFirstPacketTimestamp().AsTime().Equal(first) {
		t.Errorf("FirstPacketTimestamp = %v, want %v", got.GetFirstPacketTimestamp(), first)
	}
	if got.GetLastPacketTimestamp() == nil || !got.GetLastPacketTimestamp().AsTime().Equal(last) {
		t.Errorf("LastPacketTimestamp = %v, want %v", got.GetLastPacketTimestamp(), last)
	}
}

func TestNewLtaLogSenderPreservesOrderAndMapsMultipleLogs(t *testing.T) {
	input := []ltalog.LtaLog{
		{RespPort: 80, Proto: "tcp", ConnState: "SF", OrigPkts: 1},
		{RespPort: 53, Proto: "udp", ConnState: "S0", OrigPkts: 2},
		{RespPort: 443, Proto: "tcp", ConnState: "REJ", OrigPkts: 3},
	}
	client := &senderTestClient{response: &lta.SendLtaLogsResponse{}}

	if err := NewLtaLogSender(client)(input); err != nil {
		t.Fatalf("sender() returned error: %v", err)
	}

	got := client.request.GetLtaLogs()
	if len(got) != len(input) {
		t.Fatalf("request contains %d logs, want %d", len(got), len(input))
	}
	for i := range input {
		if got[i].GetRespPort() != input[i].RespPort {
			t.Errorf("log[%d].RespPort = %d, want %d", i, got[i].GetRespPort(), input[i].RespPort)
		}
		if got[i].GetProto() != input[i].Proto {
			t.Errorf("log[%d].Proto = %q, want %q", i, got[i].GetProto(), input[i].Proto)
		}
		if got[i].GetConnState() != input[i].ConnState {
			t.Errorf("log[%d].ConnState = %q, want %q", i, got[i].GetConnState(), input[i].ConnState)
		}
		if got[i].GetOrigPkts() != input[i].OrigPkts {
			t.Errorf("log[%d].OrigPkts = %d, want %d", i, got[i].GetOrigPkts(), input[i].OrigPkts)
		}
	}
}

func TestNewLtaLogSenderHandlesEmptyInput(t *testing.T) {
	client := &senderTestClient{response: &lta.SendLtaLogsResponse{}}

	if err := NewLtaLogSender(client)(nil); err != nil {
		t.Fatalf("sender(nil) returned error: %v", err)
	}
	if client.calls != 1 {
		t.Fatalf("SendLtaLogs() calls = %d, want 1", client.calls)
	}
	if client.request == nil {
		t.Fatal("request is nil")
	}
	if client.request.LtaLogs == nil {
		t.Error("request.LtaLogs is nil, want an initialized empty slice")
	}
	if got := len(client.request.GetLtaLogs()); got != 0 {
		t.Errorf("request contains %d logs, want 0", got)
	}
}

func TestNewLtaLogSenderWrapsClientError(t *testing.T) {
	clientErr := errors.New("connection unavailable")
	client := &senderTestClient{err: clientErr}

	err := NewLtaLogSender(client)([]ltalog.LtaLog{{RespPort: 80}})
	if !errors.Is(err, clientErr) {
		t.Fatalf("sender() error = %v, want wrapped %v", err, clientErr)
	}
	if !strings.Contains(err.Error(), "NewGRPCLogSender: send logs") {
		t.Errorf("error = %q, want sender context in error", err)
	}
}

func TestNewLtaLogSenderCreatesSixtySecondTimeout(t *testing.T) {
	client := &senderTestClient{response: &lta.SendLtaLogsResponse{}}
	if err := NewLtaLogSender(client)(nil); err != nil {
		t.Fatalf("sender() returned error: %v", err)
	}

	if client.ctx == nil {
		t.Fatal("SendLtaLogs() received nil context")
	}
	deadline, ok := client.ctx.Deadline()
	if !ok {
		t.Fatal("SendLtaLogs() context has no deadline")
	}
	timeout := deadline.Sub(client.calledAt)
	if timeout < 59*time.Second || timeout > time.Minute {
		t.Errorf("context timeout = %s, want approximately 60 seconds", timeout)
	}
	if client.ctxErrAtCall != nil {
		t.Errorf("context was canceled before SendLtaLogs() started: %v", client.ctxErrAtCall)
	}
	if !errors.Is(client.ctx.Err(), context.Canceled) {
		t.Errorf("context error after sender returns = %v, want context.Canceled", client.ctx.Err())
	}
}

func TestNewLtaLogSenderAcceptsNilResponseWithoutError(t *testing.T) {
	client := &senderTestClient{}

	if err := NewLtaLogSender(client)(nil); err != nil {
		t.Fatalf("sender() returned error for nil response and nil RPC error: %v", err)
	}
	if client.calls != 1 {
		t.Errorf("SendLtaLogs() calls = %d, want 1", client.calls)
	}
}

func TestNewLtaLogSenderCreatesValidProtobufTimestamps(t *testing.T) {
	first := time.Date(2025, time.January, 1, 0, 0, 0, 1, time.UTC)
	last := time.Date(2025, time.January, 1, 0, 0, 1, 999999999, time.UTC)
	client := &senderTestClient{response: &lta.SendLtaLogsResponse{}}

	input := []ltalog.LtaLog{{
		FirstPacketTimestamp: first,
		LastPacketTimestamp:  last,
	}}
	if err := NewLtaLogSender(client)(input); err != nil {
		t.Fatalf("sender() returned error: %v", err)
	}

	got := client.request.GetLtaLogs()[0]
	if err := got.GetFirstPacketTimestamp().CheckValid(); err != nil {
		t.Errorf("first packet timestamp is invalid: %v", err)
	}
	if err := got.GetLastPacketTimestamp().CheckValid(); err != nil {
		t.Errorf("last packet timestamp is invalid: %v", err)
	}
	if !got.GetFirstPacketTimestamp().AsTime().Equal(first) {
		t.Errorf("first timestamp = %s, want %s", got.GetFirstPacketTimestamp().AsTime(), first)
	}
	if !got.GetLastPacketTimestamp().AsTime().Equal(last) {
		t.Errorf("last timestamp = %s, want %s", got.GetLastPacketTimestamp().AsTime(), last)
	}
}
