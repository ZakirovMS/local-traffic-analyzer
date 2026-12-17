package api

import (
	"context"
	"database/sql/driver"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
)

var trafficLogColumns = []string{
	"id",
	"first_packet_timestamp",
	"last_packet_timestamp",
	"resp_port",
	"proto",
	"conn_state",
	"orig_pkts",
	"orig_ip_bytes",
	"resp_ip_bytes",
	"malicious_probability",
	"benign_probability",
}

const logsQueryWithoutFilter = `(?s)^\s*SELECT\s+id,\s*first_packet_timestamp,\s*last_packet_timestamp,\s*resp_port,\s*proto,\s*conn_state,\s*orig_pkts,\s*orig_ip_bytes,\s*resp_ip_bytes,\s*malicious_probability,\s*benign_probability\s+FROM\s+lta\.logs\s+ORDER\s+BY\s+first_packet_timestamp\s+ASC,\s*id\s+ASC\s*$`

const logsQueryWithFilter = `(?s)^\s*SELECT\s+id,\s*first_packet_timestamp,\s*last_packet_timestamp,\s*resp_port,\s*proto,\s*conn_state,\s*orig_pkts,\s*orig_ip_bytes,\s*resp_ip_bytes,\s*malicious_probability,\s*benign_probability\s+FROM\s+lta\.logs\s+WHERE\s+first_packet_timestamp\s+>=\s*\?\s+ORDER\s+BY\s+first_packet_timestamp\s+ASC,\s*id\s+ASC\s*$`

func newMockLogsRepository(t *testing.T) (*ClickHouseLogsRepository, sqlmock.Sqlmock) {
	t.Helper()

	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("create SQL mock: %v", err)
	}

	t.Cleanup(func() {
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Errorf("unmet SQL expectations: %v", err)
		}
		if err := db.Close(); err != nil {
			t.Errorf("close mock database: %v", err)
		}
	})

	return NewClickHouseLogsRepository(db), mock
}

func validTrafficLogRow(
	id string,
	firstPacketTimestamp time.Time,
	lastPacketTimestamp time.Time,
	respPort int64,
	proto string,
	connState string,
	origPkts int64,
	origIPBytes int64,
	respIPBytes int64,
	maliciousProbability float64,
	benignProbability float64,
) []driver.Value {
	return []driver.Value{
		id,
		firstPacketTimestamp,
		lastPacketTimestamp,
		respPort,
		proto,
		connState,
		origPkts,
		origIPBytes,
		respIPBytes,
		maliciousProbability,
		benignProbability,
	}
}

func TestClickHouseLogsRepositoryGetLogsWithoutTimestamp(t *testing.T) {
	repository, mock := newMockLogsRepository(t)

	mock.ExpectQuery(logsQueryWithoutFilter).
		WillReturnRows(sqlmock.NewRows(trafficLogColumns)).
		RowsWillBeClosed()

	logs, err := repository.GetLogs(context.Background(), nil)
	if err != nil {
		t.Fatalf("GetLogs() returned unexpected error: %v", err)
	}

	if logs == nil {
		t.Fatal("GetLogs() returned nil logs; expected an empty slice")
	}
	if len(logs) != 0 {
		t.Fatalf("GetLogs() returned %d logs; expected 0", len(logs))
	}
}

func TestClickHouseLogsRepositoryGetLogsWithTimestamp(t *testing.T) {
	repository, mock := newMockLogsRepository(t)

	fromTimestamp := time.Date(2026, 12, 15, 8, 12, 14, 125000000, time.UTC)
	firstPacketTimestamp := fromTimestamp.Add(2 * time.Second)
	lastPacketTimestamp := firstPacketTimestamp.Add(5*time.Second + 717*time.Millisecond)

	secondFirstTimestamp := firstPacketTimestamp.Add(3 * time.Second)
	secondLastTimestamp := secondFirstTimestamp.Add(1500 * time.Millisecond)

	mock.ExpectQuery(logsQueryWithFilter).
		WithArgs(fromTimestamp).
		WillReturnRows(
			sqlmock.NewRows(trafficLogColumns).
				AddRow(validTrafficLogRow(
					"550e8400-e29b-41d4-a716-446655440000",
					firstPacketTimestamp,
					lastPacketTimestamp,
					443,
					"TCP",
					"SF",
					12,
					8420,
					18240,
					0.03,
					0.97,
				)...).
				AddRow(validTrafficLogRow(
					"550e8400-e29b-41d4-a716-446655440001",
					secondFirstTimestamp,
					secondLastTimestamp,
					53,
					"UDP",
					"S0",
					4,
					512,
					256,
					0.85,
					0.15,
				)...),
		).
		RowsWillBeClosed()

	logs, err := repository.GetLogs(context.Background(), &fromTimestamp)
	if err != nil {
		t.Fatalf("GetLogs() returned unexpected error: %v", err)
	}

	expected := []TrafficLog{
		{
			ID:                   "550e8400-e29b-41d4-a716-446655440000",
			FirstPacketTimestamp: firstPacketTimestamp,
			LastPacketTimestamp:  lastPacketTimestamp,
			RespPort:             443,
			Proto:                "TCP",
			ConnState:            "SF",
			OrigPkts:             12,
			OrigIPBytes:          8420,
			RespIPBytes:          18240,
			MaliciousProbability: 0.03,
			BenignProbability:    0.97,
		},
		{
			ID:                   "550e8400-e29b-41d4-a716-446655440001",
			FirstPacketTimestamp: secondFirstTimestamp,
			LastPacketTimestamp:  secondLastTimestamp,
			RespPort:             53,
			Proto:                "UDP",
			ConnState:            "S0",
			OrigPkts:             4,
			OrigIPBytes:          512,
			RespIPBytes:          256,
			MaliciousProbability: 0.85,
			BenignProbability:    0.15,
		},
	}

	if !reflect.DeepEqual(logs, expected) {
		t.Errorf("GetLogs() returned unexpected logs:\n got: %#v\nwant: %#v", logs, expected)
	}
}

func TestClickHouseLogsRepositoryGetLogsQueryError(t *testing.T) {
	repository, mock := newMockLogsRepository(t)

	dbErr := errors.New("clickhouse is unavailable")
	mock.ExpectQuery(logsQueryWithoutFilter).WillReturnError(dbErr)

	logs, err := repository.GetLogs(context.Background(), nil)
	if err == nil {
		t.Fatal("GetLogs() expected an error, got nil")
	}
	if !errors.Is(err, dbErr) {
		t.Errorf("GetLogs() error = %v; expected it to wrap %v", err, dbErr)
	}
	if !strings.Contains(err.Error(), "query traffic logs") {
		t.Errorf("GetLogs() error %q does not contain query context", err)
	}
	if logs != nil {
		t.Errorf("GetLogs() returned logs after query failure: %#v", logs)
	}
}

func TestClickHouseLogsRepositoryGetLogsScanError(t *testing.T) {
	repository, mock := newMockLogsRepository(t)

	row := validTrafficLogRow(
		"550e8400-e29b-41d4-a716-446655440000",
		time.Date(2026, 12, 15, 8, 12, 14, 0, time.UTC),
		time.Date(2026, 12, 15, 8, 12, 19, 0, time.UTC),
		443,
		"TCP",
		"SF",
		12,
		8420,
		18240,
		0.03,
		0.97,
	)
	row[6] = "not-a-number" // orig_pkts must be convertible to uint64.

	mock.ExpectQuery(logsQueryWithoutFilter).
		WillReturnRows(sqlmock.NewRows(trafficLogColumns).AddRow(row...)).
		RowsWillBeClosed()

	logs, err := repository.GetLogs(context.Background(), nil)
	if err == nil {
		t.Fatal("GetLogs() expected a scan error, got nil")
	}
	if !strings.Contains(err.Error(), "scan traffic log") {
		t.Errorf("GetLogs() error %q does not contain scan context", err)
	}
	if logs != nil {
		t.Errorf("GetLogs() returned logs after scan failure: %#v", logs)
	}
}

func TestClickHouseLogsRepositoryGetLogsIterationError(t *testing.T) {
	repository, mock := newMockLogsRepository(t)

	iterationErr := errors.New("simulated rows iteration failure")
	row := validTrafficLogRow(
		"550e8400-e29b-41d4-a716-446655440000",
		time.Date(2026, 12, 15, 8, 12, 14, 0, time.UTC),
		time.Date(2026, 12, 15, 8, 12, 19, 0, time.UTC),
		443,
		"TCP",
		"SF",
		12,
		8420,
		18240,
		0.03,
		0.97,
	)

	mock.ExpectQuery(logsQueryWithoutFilter).
		WillReturnRows(
			sqlmock.NewRows(trafficLogColumns).
				AddRow(row...).
				RowError(1, iterationErr),
		).
		RowsWillBeClosed()

	logs, err := repository.GetLogs(context.Background(), nil)
	if err == nil {
		t.Fatal("GetLogs() expected an iteration error, got nil")
	}
	if !errors.Is(err, iterationErr) {
		t.Errorf("GetLogs() error = %v; expected it to wrap %v", err, iterationErr)
	}
	if !strings.Contains(err.Error(), "iterate traffic logs") {
		t.Errorf("GetLogs() error %q does not contain iteration context", err)
	}
	if logs != nil {
		t.Errorf("GetLogs() returned logs after iteration failure: %#v", logs)
	}
}

func TestClickHouseLogsRepositoryGetLogsCloseError(t *testing.T) {
	repository, mock := newMockLogsRepository(t)

	closeErr := errors.New("simulated rows close failure")
	row := validTrafficLogRow(
		"550e8400-e29b-41d4-a716-446655440000",
		time.Date(2026, 12, 15, 8, 12, 14, 0, time.UTC),
		time.Date(2026, 12, 15, 8, 12, 19, 0, time.UTC),
		443,
		"TCP",
		"SF",
		12,
		8420,
		18240,
		0.03,
		0.97,
	)
	row[6] = "not-a-number"

	mock.ExpectQuery(logsQueryWithoutFilter).
		WillReturnRows(
			sqlmock.NewRows(trafficLogColumns).
				AddRow(row...).
				CloseError(closeErr),
		).
		RowsWillBeClosed()

	logs, err := repository.GetLogs(context.Background(), nil)
	if err == nil {
		t.Fatal("GetLogs() expected scan and close errors, got nil")
	}
	if !strings.Contains(err.Error(), "scan traffic log") {
		t.Errorf("GetLogs() error %q does not contain scan context", err)
	}
	if !strings.Contains(err.Error(), "close traffic logs rows") {
		t.Errorf("GetLogs() error %q does not contain close context", err)
	}
	if !errors.Is(err, closeErr) {
		t.Errorf("GetLogs() error = %v; expected it to wrap %v", err, closeErr)
	}
	if logs != nil {
		t.Errorf("GetLogs() returned logs after failure: %#v", logs)
	}
}

func TestClickHouseLogsRepositoryGetLogsCanceledContext(t *testing.T) {
	repository, _ := newMockLogsRepository(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	logs, err := repository.GetLogs(ctx, nil)
	if err == nil {
		t.Fatal("GetLogs() expected context cancellation error, got nil")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("GetLogs() error = %v; expected context.Canceled", err)
	}
	if logs != nil {
		t.Errorf("GetLogs() returned logs for canceled context: %#v", logs)
	}
}
