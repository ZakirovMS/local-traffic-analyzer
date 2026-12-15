package api

import (
	"encoding/json"
	"net/http"
	"time"
)

type Handler struct {
	repository LogsRepository
}

func NewHandler(repository LogsRepository) http.Handler {
	handler := &Handler{
		repository: repository,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/logs", handler.getLogs)

	return mux
}

func (h *Handler) getLogs(w http.ResponseWriter, r *http.Request) {
	var fromTimestamp *time.Time

	rawTimestamp := r.URL.Query().Get("from_timestamp")

	if rawTimestamp != "" {
		timestamp, err := time.Parse(time.RFC3339Nano, rawTimestamp)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid from_timestamp")
			return
		}

		fromTimestamp = &timestamp
	}

	logs, err := h.repository.GetLogs(r.Context(), fromTimestamp)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to retrieve logs")
		return
	}

	writeJSON(w, http.StatusOK, logs)
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)

	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{
		"error": message,
	})
}
