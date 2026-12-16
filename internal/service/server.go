package service

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	lta "github.com/ZakirovMS/local-traffic-analyzer/gen/proto/lta/v1"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/ltalog"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/model"
)

type LtaServer struct {
	lta.UnimplementedLtaServiceServer
	engine *model.Engine
	dbConn *driver.Conn
}

func NewLtaServer(engine *model.Engine, dbConn *driver.Conn) *LtaServer {
	return &LtaServer{engine: engine, dbConn: dbConn}
}

func convertLog(item *lta.LtaLog) (ltalog.LtaLog, error) {
	if item == nil {
		return ltalog.LtaLog{}, errors.New("convertLog: log is null")
	}

	if item.RespPort > 65535 {
		return ltalog.LtaLog{}, fmt.Errorf("convertLog: invalid resp_port: %d", item.RespPort)
	}

	proto := strings.ToLower(item.Proto)
	if proto != "tcp" && proto != "udp" {
		return ltalog.LtaLog{}, fmt.Errorf("convertLog: invalid proto: %s", item.Proto)
	}

	if item.ConnState == "" {
		return ltalog.LtaLog{}, errors.New("convertLog: conn_state is empty")
	}

	first, last, err := convertTimestamps(item)
	if err != nil {
		return ltalog.LtaLog{}, err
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

func convertTimestamps(item *lta.LtaLog) (first, last time.Time, err error) {
	if item.FirstPacketTimestamp == nil || item.LastPacketTimestamp == nil {
		return time.Time{}, time.Time{}, errors.New("convertTimestamps: timestamp is missing")
	}

	if err := item.FirstPacketTimestamp.CheckValid(); err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("convertTimestamps: invalid first timestamp: %w", err)
	}

	if err := item.LastPacketTimestamp.CheckValid(); err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("convertTimestamps: invalid last timestamp: %w", err)
	}

	first = item.FirstPacketTimestamp.AsTime().UTC()
	last = item.LastPacketTimestamp.AsTime().UTC()

	if first.After(last) {
		return time.Time{}, time.Time{}, errors.New("convertTimestamps: first timestamp is after last timestamp")
	}

	return first, last, nil
}
