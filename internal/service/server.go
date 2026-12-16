package service

import (
	"context"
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

func (s *LtaServer) SendLtaLogs(ctx context.Context, request *lta.SendLtaLogsRequest) (*lta.SendLtaLogsResponse, error) {
	if request == nil || len(request.GetLtaLogs()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "empty lta logs")
	}

	if len(request.GetLtaLogs()) > model.MODEL_BATCH_SIZE {
		return nil, status.Errorf(codes.InvalidArgument, "batch size exceeds limit: %d", model.MODEL_BATCH_SIZE)
	}

	logs := make([]ltalog.LtaLog, 0, len(request.GetLtaLogs()))

	for i, item := range request.GetLtaLogs() {
		log, err := convertLog(item)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "lta_logs[%d]: %v", i, err)
		}

		logs = append(logs, log)
	}

	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}

	predictions, err := s.engine.Predict(logs)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "model prediction failed: %v", err)
	}

	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}

	if err := storage.Insert(ctx, s.dbConn, logs, predictions); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, status.FromContextError(ctxErr).Err()
		}

		return nil, status.Errorf(codes.Unavailable, "ClickHouse insert failed: %v", err)
	}

	return &lta.SendLtaLogsResponse{}, nil
}

func convertLog(item *lta.LtaLog) (ltalog.LtaLog, error) {
	if item == nil {
		return ltalog.LtaLog{}, fmt.Errorf("log is nil")
	}

	if item.GetRespPort() > 65535 {
		return ltalog.LtaLog{}, fmt.Errorf("invalid response port: %d", item.GetRespPort())
	}

	proto := strings.ToLower(strings.TrimSpace(item.GetProto()))
	if proto != "tcp" && proto != "udp" {
		return ltalog.LtaLog{}, fmt.Errorf("unsupported protocol: %s", proto)
	}

	connState := strings.TrimSpace(item.GetConnState())
	if connState == "" {
		return ltalog.LtaLog{}, fmt.Errorf("connection state is empty")
	}

	firstTimestamp, lastTimestamp, err := convertTimestamps(item)
	if err != nil {
		return ltalog.LtaLog{}, err
	}

	return ltalog.LtaLog{
		RespPort:             item.GetRespPort(),
		Proto:                proto,
		ConnState:            connState,
		OrigPkts:             item.GetOrigPkts(),
		OrigIPBytes:          item.GetOrigIpBytes(),
		RespIPBytes:          item.GetRespIpBytes(),
		FirstPacketTimestamp: firstTimestamp,
		LastPacketTimestamp:  lastTimestamp,
	}, nil
}

func convertTimestamps(item *lta.LtaLog) (time.Time, time.Time, error) {
	if item.FirstPacketTimestamp == nil || item.LastPacketTimestamp == nil {
		return time.Time{}, time.Time{}, fmt.Errorf("packet timestamps are required")
	}

	if err := item.FirstPacketTimestamp.CheckValid(); err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("invalid first packet timestamp: %w", err)
	}

	if err := item.LastPacketTimestamp.CheckValid(); err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("invalid last packet timestamp: %w", err)
	}

	firstTimestamp := item.FirstPacketTimestamp.AsTime().UTC()
	lastTimestamp := item.LastPacketTimestamp.AsTime().UTC()

	if firstTimestamp.After(lastTimestamp) {
		return time.Time{}, time.Time{}, fmt.Errorf("first packet timestamp is after last packet timestamp")
	}

	return firstTimestamp, lastTimestamp, nil
}
