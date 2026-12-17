package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	_ "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/api"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/config"
)

func main() {
	configPath := flag.String("config", "config.json", "path to config.json")
	flag.Parse()

	if err := run(*configPath); err != nil {
		slog.Error("API server stopped", "error", err)
		os.Exit(1)
	}
}

func run(configPath string) (runErr error) {
	cfg, err := config.LoadAPI(configPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	db, err := openClickHouse(cfg.ClickHouse.URL)
	if err != nil {
		return err
	}

	defer func() {
		if err := db.Close(); err != nil {
			runErr = errors.Join(
				runErr,
				fmt.Errorf("close ClickHouse connection: %w", err),
			)
		}
	}()

	server := newHTTPServer(db, cfg.HTTP.ListenAddress)

	return serveHTTP(server)
}

func openClickHouse(clickhouseURL string) (*sql.DB, error) {
	db, err := sql.Open("clickhouse", clickhouseURL)
	if err != nil {
		return nil, fmt.Errorf("open ClickHouse connection: %w", err)
	}

	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(time.Hour)

	pingCtx, cancelPing := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)
	defer cancelPing()

	if err := db.PingContext(pingCtx); err != nil {
		connectionErr := fmt.Errorf("connect to ClickHouse: %w", err)

		if closeErr := db.Close(); closeErr != nil {
			return nil, errors.Join(
				connectionErr,
				fmt.Errorf("close ClickHouse connection: %w", closeErr),
			)
		}

		return nil, connectionErr
	}

	slog.Info("Connected to ClickHouse")

	return db, nil
}

func newHTTPServer(db *sql.DB, address string) *http.Server {
	repository := api.NewClickHouseLogsRepository(db)
	handler := api.NewHandler(repository)

	return &http.Server{
		Addr:              address,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
}

func serveHTTP(server *http.Server) error {
	stopCtx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stop()

	serverErrors := make(chan error, 1)

	go func() {
		slog.Info("Starting API server", "address", server.Addr)
		serverErrors <- server.ListenAndServe()
	}()

	return waitForHTTPServer(stopCtx, server, serverErrors)
}

func waitForHTTPServer(
	ctx context.Context,
	server *http.Server,
	serverErrors <-chan error,
) error {
	select {
	case err := <-serverErrors:
		return wrapHTTPServerError(err)

	case <-ctx.Done():
		slog.Info("Shutting down API server")

		shutdownCtx, cancelShutdown := context.WithTimeout(
			context.Background(),
			10*time.Second,
		)
		defer cancelShutdown()

		if err := server.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutdown API server: %w", err)
		}

		return wrapHTTPServerError(<-serverErrors)
	}
}

func wrapHTTPServerError(err error) error {
	if err == nil || errors.Is(err, http.ErrServerClosed) {
		return nil
	}

	return fmt.Errorf("HTTP server: %w", err)
}
