package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

type LogsRepository interface {
	GetLogs(ctx context.Context, fromTimestamp *time.Time) ([]TrafficLog, error)
}

type ClickHouseLogsRepository struct {
	db *sql.DB
}

func NewClickHouseLogsRepository(db *sql.DB) *ClickHouseLogsRepository {
	return &ClickHouseLogsRepository{db: db}
}

func (r *ClickHouseLogsRepository) GetLogs(
	ctx context.Context,
	fromTimestamp *time.Time,
) (logs []TrafficLog, resultErr error) {
	query := `
		SELECT
			id,
			first_packet_timestamp,
			last_packet_timestamp,
			resp_port,
			proto,
			conn_state,
			orig_pkts,
			orig_ip_bytes,
			resp_ip_bytes,
			malicious_probability,
			benign_probability
		FROM lta.logs
	`

	var args []any

	if fromTimestamp != nil {
		query += ` WHERE first_packet_timestamp >= ?`
		args = append(args, *fromTimestamp)
	}

	query += ` ORDER BY first_packet_timestamp ASC, id ASC`

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query traffic logs: %w", err)
	}

	defer func() {
		if err := rows.Close(); err != nil {
			resultErr = errors.Join(
				resultErr,
				fmt.Errorf("close traffic logs rows: %w", err),
			)
		}
	}()

	logs = make([]TrafficLog, 0)

	for rows.Next() {
		var log TrafficLog

		if err := rows.Scan(
			&log.ID,
			&log.FirstPacketTimestamp,
			&log.LastPacketTimestamp,
			&log.RespPort,
			&log.Proto,
			&log.ConnState,
			&log.OrigPkts,
			&log.OrigIPBytes,
			&log.RespIPBytes,
			&log.MaliciousProbability,
			&log.BenignProbability,
		); err != nil {
			return nil, fmt.Errorf("scan traffic log: %w", err)
		}

		logs = append(logs, log)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate traffic logs: %w", err)
	}

	return logs, nil
}
