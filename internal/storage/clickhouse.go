package storage

import (
	"context"
	"errors"
	"fmt"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/ltalog"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/model"
)

const LTA_LOGS_TABLE string = "lta.logs"

func NewClickHouseConn(ctx context.Context, dsn string) (*driver.Conn, error) {
	options, err := clickhouse.ParseDSN(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse ClickHouse URL: %w", err)
	}

	conn, err := clickhouse.Open(options)
	if err != nil {
		return nil, fmt.Errorf("open ClickHouse: %w", err)
	}

	if err := conn.Ping(ctx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ping ClickHouse: %w", err)
	}

	return &conn, nil
}

func Insert(
	ctx context.Context,
	conn *driver.Conn,
	logs []ltalog.LtaLog,
	predictions []model.Prediction,
) (retErr error) {
	if len(logs) != len(predictions) {
		return fmt.Errorf(
			"Insert: logs/predictions count mismatch: %d != %d",
			len(logs),
			len(predictions),
		)
	}

	if len(logs) == 0 {
		return nil
	}

	query := fmt.Sprintf(
		"INSERT INTO %s"+
			"(first_packet_timestamp, last_packet_timestamp,"+
			"resp_port, proto, conn_state,"+
			"orig_pkts, orig_ip_bytes, resp_ip_bytes,"+
			"malicious_probability, benign_probability)",
		LTA_LOGS_TABLE,
	)

	batch, err := (*conn).PrepareBatch(ctx, query)
	if err != nil {
		return fmt.Errorf("Insert: prepare ClickHouse batch: %w", err)
	}

	defer func() {
		if err := batch.Close(); err != nil {
			retErr = errors.Join(
				retErr,
				fmt.Errorf("Insert: close ClickHouse batch: %w", err),
			)
		}
	}()

	for i, item := range logs {
		prediction := predictions[i]

		if err := batch.Append(
			item.FirstPacketTimestamp.UTC(),
			item.LastPacketTimestamp.UTC(),
			item.RespPort,
			item.Proto,
			item.ConnState,
			item.OrigPkts,
			item.OrigIPBytes,
			item.RespIPBytes,
			prediction.MaliciousProbability,
			prediction.BenignProbability,
		); err != nil {
			return fmt.Errorf("Insert: append ClickHouse row %d: %w", i, err)
		}
	}

	if err := batch.Send(); err != nil {
		return fmt.Errorf("Insert: send ClickHouse batch: %w", err)
	}

	return nil
}
