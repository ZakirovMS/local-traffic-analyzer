package service

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	lta "github.com/ZakirovMS/local-traffic-analyzer/gen/proto/lta/v1"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/model"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func validProtoLog() *lta.LtaLog {
	return &lta.LtaLog{
		RespPort:             443,
		Proto:                "tcp",
		ConnState:            "SF",
		OrigPkts:             10,
		OrigIpBytes:          1200,
		RespIpBytes:          2400,
		FirstPacketTimestamp: timestamppb.New(time.Date(2026, time.December, 17, 10, 0, 0, 0, time.UTC)),
		LastPacketTimestamp:  timestamppb.New(time.Date(2026, time.December, 17, 10, 1, 0, 0, time.UTC)),
	}
}

func TestNewLtaServer(t *testing.T) {
	server := NewLtaServer(nil, nil)
	if server == nil {
		t.Fatal("NewLtaServer() returned nil")
	}
	if server.engine != nil {
		t.Error("engine is not nil, want nil")
	}
	if server.dbConn != nil {
		t.Error("dbConn is not nil, want nil")
	}
}

func TestSendLtaLogsRejectsNilOrEmptyRequest(t *testing.T) {
	server := NewLtaServer(nil, nil)

	tests := []struct {
		name string
		req  *lta.SendLtaLogsRequest
	}{
		{name: "nil request", req: nil},
		{name: "nil logs", req: &lta.SendLtaLogsRequest{}},
		{name: "empty logs", req: &lta.SendLtaLogsRequest{LtaLogs: []*lta.LtaLog{}}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			response, err := server.SendLtaLogs(context.Background(), tt.req)
			if response != nil {
				t.Errorf("response = %v, want nil", response)
			}
			if status.Code(err) != codes.InvalidArgument {
				t.Fatalf("status.Code(err) = %s, want %s (err: %v)", status.Code(err), codes.InvalidArgument, err)
			}
			if !strings.Contains(err.Error(), "lta_logs must contain at least one row") {
				t.Errorf("error = %q, want empty-log validation message", err)
			}
		})
	}
}

func TestSendLtaLogsRejectsRequestAboveBatchLimit(t *testing.T) {
	server := NewLtaServer(nil, nil)
	logs := make([]*lta.LtaLog, model.MODEL_BATCH_SIZE+1)

	response, err := server.SendLtaLogs(context.Background(), &lta.SendLtaLogsRequest{LtaLogs: logs})
	if response != nil {
		t.Errorf("response = %v, want nil", response)
	}
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("status.Code(err) = %s, want %s (err: %v)", status.Code(err), codes.InvalidArgument, err)
	}
	if !strings.Contains(err.Error(), fmt.Sprintf("at most %d logs", model.MODEL_BATCH_SIZE)) {
		t.Errorf("error = %q, want batch-limit message", err)
	}
}

func TestSendLtaLogsRejectsInvalidRows(t *testing.T) {
	missingTimestamp := validProtoLog()
	missingTimestamp.FirstPacketTimestamp = nil

	invalidTimestamp := validProtoLog()
	invalidTimestamp.FirstPacketTimestamp = &timestamppb.Timestamp{Seconds: 0, Nanos: 1_000_000_000}

	reversedTimestamps := validProtoLog()
	reversedTimestamps.FirstPacketTimestamp = timestamppb.New(time.Date(2026, time.December, 17, 10, 2, 0, 0, time.UTC))

	emptyState := validProtoLog()
	emptyState.ConnState = ""

	tests := []struct {
		name string
		item *lta.LtaLog
		want string
	}{
		{name: "nil row", item: nil, want: "log is null"},
		{name: "port above maximum", item: func() *lta.LtaLog { x := validProtoLog(); x.RespPort = 65536; return x }(), want: "outside TCP/UDP port range"},
		{name: "unsupported protocol", item: func() *lta.LtaLog { x := validProtoLog(); x.Proto = "icmp"; return x }(), want: "unsupported proto"},
		{name: "missing timestamp", item: missingTimestamp, want: "packet timestamps are required"},
		{name: "invalid timestamp", item: invalidTimestamp, want: "invalid first_packet_timestamp"},
		{name: "first timestamp after last", item: reversedTimestamps, want: "first packet timestamp is after last packet timestamp"},
		{name: "empty connection state", item: emptyState, want: "conn_state is empty"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := NewLtaServer(nil, nil)
			response, err := server.SendLtaLogs(context.Background(), &lta.SendLtaLogsRequest{LtaLogs: []*lta.LtaLog{tt.item}})
			if response != nil {
				t.Errorf("response = %v, want nil", response)
			}
			if status.Code(err) != codes.InvalidArgument {
				t.Fatalf("status.Code(err) = %s, want %s (err: %v)", status.Code(err), codes.InvalidArgument, err)
			}
			if !strings.Contains(err.Error(), "lta_logs[0]") {
				t.Errorf("error = %q, want row index", err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want substring %q", err, tt.want)
			}
		})
	}
}

func TestSendLtaLogsReportsInvalidRowIndex(t *testing.T) {
	valid := validProtoLog()
	invalid := validProtoLog()
	invalid.Proto = "icmp"

	server := NewLtaServer(nil, nil)
	_, err := server.SendLtaLogs(context.Background(), &lta.SendLtaLogsRequest{
		LtaLogs: []*lta.LtaLog{valid, invalid},
	})

	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("status.Code(err) = %s, want %s (err: %v)", status.Code(err), codes.InvalidArgument, err)
	}
	if !strings.Contains(err.Error(), "lta_logs[1]") {
		t.Errorf("error = %q, want second row index", err)
	}
}

func TestConvertLogMapsFieldsAndNormalizesProtocol(t *testing.T) {
	first := time.Date(2026, time.December, 17, 12, 0, 0, 123, time.FixedZone("UTC+2", 2*60*60))
	last := first.Add(90 * time.Second)
	item := &lta.LtaLog{
		RespPort:             65535,
		Proto:                "TcP",
		ConnState:            "SF",
		OrigPkts:             17,
		OrigIpBytes:          2048,
		RespIpBytes:          4096,
		FirstPacketTimestamp: timestamppb.New(first),
		LastPacketTimestamp:  timestamppb.New(last),
	}

	got, err := convertLog(item)
	if err != nil {
		t.Fatalf("convertLog() returned error: %v", err)
	}

	if got.RespPort != 65535 {
		t.Errorf("RespPort = %d, want 65535", got.RespPort)
	}
	if got.Proto != "tcp" {
		t.Errorf("Proto = %q, want tcp", got.Proto)
	}
	if got.ConnState != "SF" {
		t.Errorf("ConnState = %q, want SF", got.ConnState)
	}
	if got.OrigPkts != 17 {
		t.Errorf("OrigPkts = %d, want 17", got.OrigPkts)
	}
	if got.OrigIPBytes != 2048 {
		t.Errorf("OrigIPBytes = %d, want 2048", got.OrigIPBytes)
	}
	if got.RespIPBytes != 4096 {
		t.Errorf("RespIPBytes = %d, want 4096", got.RespIPBytes)
	}
	if !got.FirstPacketTimestamp.Equal(first.UTC()) {
		t.Errorf("FirstPacketTimestamp = %s, want %s", got.FirstPacketTimestamp, first.UTC())
	}
	if !got.LastPacketTimestamp.Equal(last.UTC()) {
		t.Errorf("LastPacketTimestamp = %s, want %s", got.LastPacketTimestamp, last.UTC())
	}
	if got.FirstPacketTimestamp.Location() != time.UTC || got.LastPacketTimestamp.Location() != time.UTC {
		t.Error("converted timestamps are not in UTC")
	}
}

func TestConvertLogAcceptsUDPAndPortZero(t *testing.T) {
	item := validProtoLog()
	item.RespPort = 0
	item.Proto = "UDP"

	got, err := convertLog(item)
	if err != nil {
		t.Fatalf("convertLog() returned error: %v", err)
	}
	if got.RespPort != 0 {
		t.Errorf("RespPort = %d, want 0", got.RespPort)
	}
	if got.Proto != "udp" {
		t.Errorf("Proto = %q, want udp", got.Proto)
	}
}

func TestConvertTimestampsAcceptsEqualTimestamps(t *testing.T) {
	same := timestamppb.New(time.Date(2026, time.December, 17, 10, 0, 0, 0, time.UTC))
	item := &lta.LtaLog{FirstPacketTimestamp: same, LastPacketTimestamp: same}

	first, last, err := convertTimestamps(item)
	if err != nil {
		t.Fatalf("convertTimestamps() returned error: %v", err)
	}
	if !first.Equal(last) {
		t.Errorf("timestamps differ: first=%s last=%s", first, last)
	}
}

func TestConvertTimestampsRejectsMissingTimestamps(t *testing.T) {
	tests := []struct {
		name  string
		first *timestamppb.Timestamp
		last  *timestamppb.Timestamp
	}{
		{name: "both missing"},
		{name: "first missing", last: timestamppb.Now()},
		{name: "last missing", first: timestamppb.Now()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := convertTimestamps(&lta.LtaLog{
				FirstPacketTimestamp: tt.first,
				LastPacketTimestamp:  tt.last,
			})
			if err == nil || !strings.Contains(err.Error(), "packet timestamps are required") {
				t.Fatalf("convertTimestamps() error = %v, want missing-timestamp error", err)
			}
		})
	}
}

func TestConvertTimestampsRejectsInvalidFirstOrLastTimestamp(t *testing.T) {
	valid := timestamppb.Now()
	invalid := &timestamppb.Timestamp{Seconds: 0, Nanos: -1}

	tests := []struct {
		name  string
		first *timestamppb.Timestamp
		last  *timestamppb.Timestamp
		want  string
	}{
		{name: "invalid first", first: invalid, last: valid, want: "invalid first_packet_timestamp"},
		{name: "invalid last", first: valid, last: invalid, want: "invalid last_packet_timestamp"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := convertTimestamps(&lta.LtaLog{
				FirstPacketTimestamp: tt.first,
				LastPacketTimestamp:  tt.last,
			})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("convertTimestamps() error = %v, want substring %q", err, tt.want)
			}
		})
	}
}

func TestConvertTimestampsRejectsFirstAfterLast(t *testing.T) {
	first := timestamppb.New(time.Date(2026, time.December, 17, 10, 1, 0, 0, time.UTC))
	last := timestamppb.New(time.Date(2026, time.December, 17, 10, 0, 0, 0, time.UTC))

	_, _, err := convertTimestamps(&lta.LtaLog{
		FirstPacketTimestamp: first,
		LastPacketTimestamp:  last,
	})
	if err == nil || !strings.Contains(err.Error(), "first packet timestamp is after last packet timestamp") {
		t.Fatalf("convertTimestamps() error = %v, want timestamp-order error", err)
	}
}
