package storage

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/ltalog"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/model"
)

const expectedInsertQuery = "INSERT INTO lta.logs" +
	"(first_packet_timestamp, last_packet_timestamp," +
	"resp_port, proto, conn_state," +
	"orig_pkts, orig_ip_bytes, resp_ip_bytes," +
	"malicious_probability, benign_probability)"

type clickHouseConnMock struct {
	driver.Conn

	prepareBatch func(
		ctx context.Context,
		query string,
		opts ...driver.PrepareBatchOption,
	) (driver.Batch, error)

	prepareCalls int
	prepareCtx   context.Context
	prepareQuery string
}

func (m *clickHouseConnMock) PrepareBatch(
	ctx context.Context,
	query string,
	opts ...driver.PrepareBatchOption,
) (driver.Batch, error) {
	m.prepareCalls++
	m.prepareCtx = ctx
	m.prepareQuery = query

	if m.prepareBatch == nil {
		return nil, errors.New("unexpected PrepareBatch call")
	}

	return m.prepareBatch(ctx, query, opts...)
}

type clickHouseBatchMock struct {
	driver.Batch

	appendCalls [][]any
	appendErrAt int
	appendErr   error
	sendErr     error
	closeErr    error

	sendCalls  int
	closeCalls int
}

func (m *clickHouseBatchMock) Append(values ...any) error {
	row := append([]any(nil), values...)
	m.appendCalls = append(m.appendCalls, row)

	if m.appendErr != nil && len(m.appendCalls)-1 == m.appendErrAt {
		return m.appendErr
	}

	return nil
}

func (m *clickHouseBatchMock) Send() error {
	m.sendCalls++
	return m.sendErr
}

func (m *clickHouseBatchMock) Close() error {
	m.closeCalls++
	return m.closeErr
}

func newMockConnection(
	batch driver.Batch,
	prepareErr error,
) (*driver.Conn, *clickHouseConnMock) {
	mock := &clickHouseConnMock{
		prepareBatch: func(
			_ context.Context,
			_ string,
			_ ...driver.PrepareBatchOption,
		) (driver.Batch, error) {
			return batch, prepareErr
		},
	}

	var conn driver.Conn = mock
	return &conn, mock
}

func TestInsertEmptyInput(t *testing.T) {
	if err := Insert(context.Background(), nil, nil, nil); err != nil {
		t.Fatalf("Insert() error = %v, want nil", err)
	}
}

func TestInsertLogsPredictionsCountMismatch(t *testing.T) {
	logs := []ltalog.LtaLog{{Proto: "TCP"}}

	err := Insert(context.Background(), nil, logs, nil)
	if err == nil {
		t.Fatal("Insert() error = nil, want count mismatch error")
	}

	want := "Insert: logs/predictions count mismatch: 1 != 0"
	if err.Error() != want {
		t.Fatalf("Insert() error = %q, want %q", err, want)
	}
}

func TestInsertSuccessfulBatch(t *testing.T) {
	firstTimestamp := time.Date(
		2026, time.January, 2, 3, 4, 5, 6,
		time.FixedZone("UTC+03", 3*60*60),
	)
	lastTimestamp := time.Date(
		2026, time.January, 2, 3, 5, 6, 7,
		time.FixedZone("UTC-04", -4*60*60),
	)
	secondTimestamp := time.Date(
		2026, time.February, 3, 4, 5, 6, 7,
		time.FixedZone("UTC+01", 60*60),
	)

	logs := []ltalog.LtaLog{
		{
			FirstPacketTimestamp: firstTimestamp,
			LastPacketTimestamp:  lastTimestamp,
			RespPort:             443,
			Proto:                "TCP",
			ConnState:            "SF",
			OrigPkts:             12,
			OrigIPBytes:          4096,
			RespIPBytes:          2048,
		},
		{
			FirstPacketTimestamp: secondTimestamp,
			LastPacketTimestamp:  secondTimestamp.Add(2 * time.Second),
			RespPort:             53,
			Proto:                "UDP",
			ConnState:            "S0",
			OrigPkts:             2,
			OrigIPBytes:          128,
			RespIPBytes:          64,
		},
	}
	predictions := []model.Prediction{
		{MaliciousProbability: 0.15, BenignProbability: 0.85},
		{MaliciousProbability: 0.92, BenignProbability: 0.08},
	}

	batch := &clickHouseBatchMock{appendErrAt: -1}
	conn, connMock := newMockConnection(batch, nil)
	ctx := context.WithValue(context.Background(), struct{}{}, "insert-test")

	if err := Insert(ctx, conn, logs, predictions); err != nil {
		t.Fatalf("Insert() error = %v, want nil", err)
	}

	if connMock.prepareCalls != 1 {
		t.Fatalf("PrepareBatch calls = %d, want 1", connMock.prepareCalls)
	}
	if connMock.prepareCtx != ctx {
		t.Fatal("PrepareBatch received a different context")
	}
	if connMock.prepareQuery != expectedInsertQuery {
		t.Fatalf("PrepareBatch query = %q, want %q", connMock.prepareQuery, expectedInsertQuery)
	}

	if len(batch.appendCalls) != 2 {
		t.Fatalf("Append calls = %d, want 2", len(batch.appendCalls))
	}

	wantRows := [][]any{
		{
			firstTimestamp.UTC(),
			lastTimestamp.UTC(),
			uint64(443),
			"TCP",
			"SF",
			uint64(12),
			uint64(4096),
			uint64(2048),
			float32(0.15),
			float32(0.85),
		},
		{
			secondTimestamp.UTC(),
			secondTimestamp.Add(2 * time.Second).UTC(),
			uint64(53),
			"UDP",
			"S0",
			uint64(2),
			uint64(128),
			uint64(64),
			float32(0.92),
			float32(0.08),
		},
	}
	if !reflect.DeepEqual(batch.appendCalls, wantRows) {
		t.Fatalf("Appended rows mismatch\n got: %#v\nwant: %#v", batch.appendCalls, wantRows)
	}

	if batch.sendCalls != 1 {
		t.Errorf("Send calls = %d, want 1", batch.sendCalls)
	}
	if batch.closeCalls != 1 {
		t.Errorf("Close calls = %d, want 1", batch.closeCalls)
	}
}

func TestInsertPrepareBatchError(t *testing.T) {
	prepareErr := errors.New("prepare failed")
	conn, connMock := newMockConnection(nil, prepareErr)

	err := Insert(
		context.Background(),
		conn,
		[]ltalog.LtaLog{{Proto: "TCP"}},
		[]model.Prediction{{MaliciousProbability: 0.1, BenignProbability: 0.9}},
	)

	if !errors.Is(err, prepareErr) {
		t.Fatalf("Insert() error = %v, want wrapped %v", err, prepareErr)
	}
	if !strings.Contains(err.Error(), "Insert: prepare ClickHouse batch") {
		t.Errorf("Insert() error = %q, want prepare error context", err)
	}
	if connMock.prepareCalls != 1 {
		t.Errorf("PrepareBatch calls = %d, want 1", connMock.prepareCalls)
	}
}

func TestInsertAppendError(t *testing.T) {
	appendErr := errors.New("append failed")
	batch := &clickHouseBatchMock{
		appendErrAt: 1,
		appendErr:   appendErr,
	}
	conn, _ := newMockConnection(batch, nil)
	logs := []ltalog.LtaLog{{Proto: "TCP"}, {Proto: "UDP"}}
	predictions := []model.Prediction{{}, {}}

	err := Insert(context.Background(), conn, logs, predictions)

	if !errors.Is(err, appendErr) {
		t.Fatalf("Insert() error = %v, want wrapped %v", err, appendErr)
	}
	if !strings.Contains(err.Error(), "Insert: append ClickHouse row 1") {
		t.Errorf("Insert() error = %q, want row index in error", err)
	}
	if len(batch.appendCalls) != 2 {
		t.Errorf("Append calls = %d, want 2", len(batch.appendCalls))
	}
	if batch.sendCalls != 0 {
		t.Errorf("Send calls = %d, want 0 after Append error", batch.sendCalls)
	}
	if batch.closeCalls != 1 {
		t.Errorf("Close calls = %d, want 1 after Append error", batch.closeCalls)
	}
}

func TestInsertSendError(t *testing.T) {
	sendErr := errors.New("send failed")
	batch := &clickHouseBatchMock{
		appendErrAt: -1,
		sendErr:     sendErr,
	}
	conn, _ := newMockConnection(batch, nil)

	err := Insert(
		context.Background(),
		conn,
		[]ltalog.LtaLog{{Proto: "TCP"}},
		[]model.Prediction{{}},
	)

	if !errors.Is(err, sendErr) {
		t.Fatalf("Insert() error = %v, want wrapped %v", err, sendErr)
	}
	if !strings.Contains(err.Error(), "Insert: send ClickHouse batch") {
		t.Errorf("Insert() error = %q, want send error context", err)
	}
	if batch.sendCalls != 1 {
		t.Errorf("Send calls = %d, want 1", batch.sendCalls)
	}
	if batch.closeCalls != 1 {
		t.Errorf("Close calls = %d, want 1", batch.closeCalls)
	}
}

func TestInsertCloseErrorAfterSuccessfulSend(t *testing.T) {
	closeErr := errors.New("close failed")
	batch := &clickHouseBatchMock{
		appendErrAt: -1,
		closeErr:    closeErr,
	}
	conn, _ := newMockConnection(batch, nil)

	err := Insert(
		context.Background(),
		conn,
		[]ltalog.LtaLog{{Proto: "TCP"}},
		[]model.Prediction{{}},
	)

	if !errors.Is(err, closeErr) {
		t.Fatalf("Insert() error = %v, want wrapped %v", err, closeErr)
	}
	if !strings.Contains(err.Error(), "Insert: close ClickHouse batch") {
		t.Errorf("Insert() error = %q, want close error context", err)
	}
	if batch.sendCalls != 1 {
		t.Errorf("Send calls = %d, want 1", batch.sendCalls)
	}
	if batch.closeCalls != 1 {
		t.Errorf("Close calls = %d, want 1", batch.closeCalls)
	}
}

func TestInsertJoinsSendAndCloseErrors(t *testing.T) {
	sendErr := errors.New("send failed")
	closeErr := errors.New("close failed")
	batch := &clickHouseBatchMock{
		appendErrAt: -1,
		sendErr:     sendErr,
		closeErr:    closeErr,
	}
	conn, _ := newMockConnection(batch, nil)

	err := Insert(
		context.Background(),
		conn,
		[]ltalog.LtaLog{{Proto: "TCP"}},
		[]model.Prediction{{}},
	)

	if !errors.Is(err, sendErr) {
		t.Errorf("Insert() error = %v, want joined send error", err)
	}
	if !errors.Is(err, closeErr) {
		t.Errorf("Insert() error = %v, want joined close error", err)
	}
	if !strings.Contains(err.Error(), "Insert: send ClickHouse batch") {
		t.Errorf("Insert() error = %q, want send error context", err)
	}
	if !strings.Contains(err.Error(), "Insert: close ClickHouse batch") {
		t.Errorf("Insert() error = %q, want close error context", err)
	}
}

func TestNewClickHouseConnSuccess(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ping" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("Ok.\n"))
	}))
	defer server.Close()

	conn, err := NewClickHouseConn(context.Background(), server.URL)
	if err != nil {
		t.Fatalf("NewClickHouseConn() error = %v, want nil", err)
	}
	if conn == nil || *conn == nil {
		t.Fatal("NewClickHouseConn() returned a nil connection")
	}
	if err := (*conn).Close(); err != nil {
		t.Errorf("connection Close() error = %v", err)
	}
}

func TestNewClickHouseConnPingError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "ClickHouse is unavailable", http.StatusInternalServerError)
	}))
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	conn, err := NewClickHouseConn(ctx, server.URL)
	if err == nil {
		if conn != nil && *conn != nil {
			_ = (*conn).Close()
		}
		t.Fatal("NewClickHouseConn() error = nil, want ping error")
	}
	if !strings.Contains(err.Error(), "ping ClickHouse") {
		t.Errorf("NewClickHouseConn() error = %q, want ping error context", err)
	}
}

func TestNewClickHouseConnInvalidDSN(t *testing.T) {
	_, err := NewClickHouseConn(context.Background(), "http://%zz")
	if err == nil {
		t.Fatal("NewClickHouseConn() error = nil, want DSN parsing error")
	}
	if !strings.Contains(err.Error(), "parse ClickHouse URL") {
		t.Errorf("NewClickHouseConn() error = %q, want DSN parsing context", err)
	}
}

func TestNewClickHouseConnMissingHost(t *testing.T) {
	_, err := NewClickHouseConn(context.Background(), "clickhouse:///database")
	if err == nil {
		t.Fatal("NewClickHouseConn() error = nil, want missing host error")
	}
	if !strings.Contains(err.Error(), "parse ClickHouse URL") {
		t.Errorf("NewClickHouseConn() error = %q, want DSN parsing context", err)
	}
}

func TestInsertBatchCloseErrorIsJoinedWithAppendError(t *testing.T) {
	appendErr := errors.New("append failed")
	closeErr := errors.New("close failed")
	batch := &clickHouseBatchMock{
		appendErrAt: 0,
		appendErr:   appendErr,
		closeErr:    closeErr,
	}
	conn, _ := newMockConnection(batch, nil)

	err := Insert(
		context.Background(),
		conn,
		[]ltalog.LtaLog{{Proto: "TCP"}},
		[]model.Prediction{{}},
	)

	if !errors.Is(err, appendErr) {
		t.Errorf("Insert() error = %v, want append error", err)
	}
	if !errors.Is(err, closeErr) {
		t.Errorf("Insert() error = %v, want close error", err)
	}
}
