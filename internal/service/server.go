package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	lta "github.com/ZakirovMS/local-traffic-analyzer/gen/proto/lta/v1"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/ltalog"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/model"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/storage"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type LtaServer struct {
	lta.UnimplementedLtaServiceServer
	engine *model.Engine
	dbConn *driver.Conn
}

func NewLtaServer(engine *model.Engine, dbConn *driver.Conn) *LtaServer {
	return &LtaServer{engine: engine, dbConn: dbConn}
}

func (s *LtaServer) SendLtaLogs(
	ctx context.Context,
	request *lta.SendLtaLogsRequest,
) (*lta.SendLtaLogsResponse, error) {
	if request == nil || len(request.GetLtaLogs()) == 0 {
		return nil,
			fmt.Errorf("%w", status.Error(
				codes.InvalidArgument,
				"lta_logs must contain at least one row",
			))
	}
	if len(request.GetLtaLogs()) > model.MODEL_BATCH_SIZE {
		return nil,
			status.Errorf(
				codes.InvalidArgument,
				"at most %d logs can be sent in one request",
				model.MODEL_BATCH_SIZE,
			)
	}

	logs := make([]ltalog.LtaLog, 0, len(request.GetLtaLogs()))
	for i, item := range request.GetLtaLogs() {
		parsed, err := convertLog(item)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "lta_logs[%d]: %v", i, err)
		}

		logs = append(logs, parsed)
	}

	predictions, err := s.engine.Predict(logs)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "inference failed: %v", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w", status.FromContextError(err).Err())
	}
	if err := storage.Insert(ctx, s.dbConn, logs, predictions); err != nil {
		return nil, status.Errorf(codes.Unavailable, "ClickHouse insert failed: %v", err)
	}

	return &lta.SendLtaLogsResponse{}, nil
}

func convertLog(item *lta.LtaLog) (ltalog.LtaLog, error) {
	if item == nil {
		return ltalog.LtaLog{}, errors.New("convertLog: log is null")
	}
	if item.RespPort > 65535 {
		return ltalog.LtaLog{},
			fmt.Errorf("convertLog: resp_port %d is outside TCP/UDP port range", item.RespPort)
	}
	proto := strings.ToLower(item.Proto)
	if proto != "tcp" && proto != "udp" {
		return ltalog.LtaLog{},
			fmt.Errorf("convertLog: unsupported proto %q", item.Proto)
	}

	first, last, err := convertTimestamps(item)
	if err != nil {
		return ltalog.LtaLog{}, fmt.Errorf("convertLog: %w", err)
	}

	if item.ConnState == "" {
		return ltalog.LtaLog{}, errors.New("convertLog: conn_state is empty")
	}

	return ltalog.LtaLog{
		RespPort:             item.RespPort,
		Proto:                proto,
		ConnState:            item.ConnState,
		OrigPkts:             item.OrigPkts,
		OrigIPBytes:          item.OrigIpBytes,
		RespIPBytes:          item.RespIpBytes,
		FirstPacketTimestamp: first,
		LastPacketTimestamp:  last,
	}, nil
}

func convertTimestamps(item *lta.LtaLog) (time.Time, time.Time, error) {
	if item.FirstPacketTimestamp == nil || item.LastPacketTimestamp == nil {
		return time.Time{}, time.Time{},
			errors.New("convertTimestamps: packet timestamps are required")
	}

	if err := item.FirstPacketTimestamp.CheckValid(); err != nil {
		return time.Time{}, time.Time{},
			fmt.Errorf("convertTimestamps: invalid first_packet_timestamp: %w", err)
	}

	if err := item.LastPacketTimestamp.CheckValid(); err != nil {
		return time.Time{}, time.Time{},
			fmt.Errorf("convertTimestamps: invalid last_packet_timestamp: %w", err)
	}

	first := item.FirstPacketTimestamp.AsTime().UTC()
	last := item.LastPacketTimestamp.AsTime().UTC()

	if first.After(last) {
		return time.Time{}, time.Time{},
			errors.New("convertTimestamps: first packet timestamp is after last packet timestamp")
	}

	return first, last, nil
}

var _ lta.LtaServiceServer = (*LtaServer)(nil)
