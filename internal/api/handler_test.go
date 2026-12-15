package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type fakeLogsRepository struct {
	logs          []TrafficLog
	err           error
	fromTimestamp *time.Time
}

func (f *fakeLogsRepository) GetLogs(
	_ context.Context,
	fromTimestamp *time.Time,
) ([]TrafficLog, error) {
	f.fromTimestamp = fromTimestamp

	return f.logs, f.err
}

func TestGetLogs(t *testing.T) {
	expectedLogs := []TrafficLog{
		{
			ID: "550e8400-e29b-41d4-a716-446655440000",
			FirstPacketTimestamp: time.Date(
				2026, 12, 15, 8, 12, 14, 125000000, time.UTC,
			),
			LastPacketTimestamp: time.Date(
				2026, 12, 15, 8, 12, 19, 842000000, time.UTC,
			),
			RespPort:             443,
			Proto:                "TCP",
			ConnState:            "SF",
			OrigPkts:             12,
			OrigIPBytes:          8420,
			RespIPBytes:          18240,
			MaliciousProbability: 0.03,
			BenignProbability:    0.97,
		},
	}

	repository := &fakeLogsRepository{
		logs: expectedLogs,
	}

	handler := NewHandler(repository)

	request := httptest.NewRequestWithContext(
		context.Background(),
		http.MethodGet,
		"/api/v1/logs",
		nil,
	)
	response := httptest.NewRecorder()

	handler.ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d",
			http.StatusOK, response.Code)
	}

	var actualLogs []TrafficLog

	if err := json.Unmarshal(response.Body.Bytes(), &actualLogs); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if len(actualLogs) != len(expectedLogs) {
		t.Fatalf("expected %d logs, got %d",
			len(expectedLogs), len(actualLogs))
	}

	if actualLogs[0].ID != expectedLogs[0].ID {
		t.Errorf("expected ID %s, got %s",
			expectedLogs[0].ID, actualLogs[0].ID)
	}

	if actualLogs[0].Proto != "TCP" {
		t.Errorf("expected protocol TCP, got %s",
			actualLogs[0].Proto)
	}
}

func TestGetLogsWithFromTimestamp(t *testing.T) {
	repository := &fakeLogsRepository{
		logs: make([]TrafficLog, 0),
	}

	handler := NewHandler(repository)

	rawTimestamp := "2026-12-15T08:12:14.125Z"

	request := httptest.NewRequestWithContext(
		context.Background(),
		http.MethodGet,
		"/api/v1/logs?from_timestamp="+rawTimestamp,
		nil,
	)
	response := httptest.NewRecorder()

	handler.ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d",
			http.StatusOK, response.Code)
	}

	if repository.fromTimestamp == nil {
		t.Fatal("expected from_timestamp to be passed to repository")
	}

	expectedTimestamp, err := time.Parse(time.RFC3339Nano, rawTimestamp)
	if err != nil {
		t.Fatalf("parse expected timestamp: %v", err)
	}

	if !repository.fromTimestamp.Equal(expectedTimestamp) {
		t.Errorf("expected timestamp %v, got %v",
			expectedTimestamp, repository.fromTimestamp)
	}
}

func TestGetLogsWithInvalidTimestamp(t *testing.T) {
	repository := &fakeLogsRepository{}
	handler := NewHandler(repository)

	request := httptest.NewRequestWithContext(
		context.Background(),
		http.MethodGet,
		"/api/v1/logs?from_timestamp=invalid",
		nil,
	)
	response := httptest.NewRecorder()

	handler.ServeHTTP(response, request)

	if response.Code != http.StatusBadRequest {
		t.Errorf("expected status %d, got %d",
			http.StatusBadRequest, response.Code)
	}
}

func TestGetLogsRepositoryError(t *testing.T) {
	repository := &fakeLogsRepository{
		err: errors.New("database error"),
	}

	handler := NewHandler(repository)

	request := httptest.NewRequestWithContext(
		context.Background(),
		http.MethodGet,
		"/api/v1/logs",
		nil,
	)
	response := httptest.NewRecorder()

	handler.ServeHTTP(response, request)

	if response.Code != http.StatusInternalServerError {
		t.Errorf("expected status %d, got %d",
			http.StatusInternalServerError, response.Code)
	}
}
