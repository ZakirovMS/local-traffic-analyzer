package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestWrapHTTPServerError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		err     error
		wantNil bool
		wantMsg string
	}{
		{name: "nil error", err: nil, wantNil: true},
		{name: "server closed", err: http.ErrServerClosed, wantNil: true},
		{name: "unexpected error", err: errors.New("listen failed"), wantMsg: "HTTP server: listen failed"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := wrapHTTPServerError(tt.err)
			if tt.wantNil {
				if got != nil {
					t.Fatalf("wrapHTTPServerError() = %v, want nil", got)
				}
				return
			}
			if got == nil || got.Error() != tt.wantMsg {
				t.Fatalf("wrapHTTPServerError() = %v, want %q", got, tt.wantMsg)
			}
			if !errors.Is(got, tt.err) {
				t.Fatalf("wrapped error %v does not preserve original error", got)
			}
		})
	}
}

func TestNewHTTPServerUsesDefaultAddress(t *testing.T) {
	t.Setenv("HTTP_ADDR", "")

	server := newHTTPServer(nil)
	if server.Addr != ":8080" {
		t.Fatalf("server address = %q, want %q", server.Addr, ":8080")
	}
	if server.ReadHeaderTimeout != 5*time.Second {
		t.Errorf("ReadHeaderTimeout = %s, want 5s", server.ReadHeaderTimeout)
	}
	if server.Handler == nil {
		t.Fatal("server handler is nil")
	}
}

func TestNewHTTPServerUsesEnvironmentAddress(t *testing.T) {
	const address = "127.0.0.1:9091"
	t.Setenv("HTTP_ADDR", address)

	server := newHTTPServer(nil)
	if server.Addr != address {
		t.Fatalf("server address = %q, want %q", server.Addr, address)
	}
}

func TestNewHTTPServerRegistersAPIHandler(t *testing.T) {
	t.Setenv("HTTP_ADDR", "")
	server := newHTTPServer(nil)

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/unknown", nil)
	server.Handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusNotFound)
	}
}

func TestWaitForHTTPServerReturnsUnexpectedServerError(t *testing.T) {
	t.Parallel()

	wantErr := errors.New("bind: address already in use")
	server := &http.Server{}
	serverErrors := make(chan error, 1)
	serverErrors <- wantErr

	gotErr := waitForHTTPServer(context.Background(), server, serverErrors)
	if gotErr == nil {
		t.Fatal("waitForHTTPServer() returned nil, want error")
	}
	if !errors.Is(gotErr, wantErr) {
		t.Fatalf("error %v does not wrap %v", gotErr, wantErr)
	}
	if !strings.Contains(gotErr.Error(), "HTTP server") {
		t.Errorf("error %q does not contain HTTP server context", gotErr)
	}
}

func TestWaitForHTTPServerTreatsServerClosedAsSuccess(t *testing.T) {
	t.Parallel()

	serverErrors := make(chan error, 1)
	serverErrors <- http.ErrServerClosed

	if err := waitForHTTPServer(context.Background(), &http.Server{}, serverErrors); err != nil {
		t.Fatalf("waitForHTTPServer() = %v, want nil", err)
	}
}

func TestWaitForHTTPServerShutsDownOnContextCancellation(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})}
	serverErrors := make(chan error, 1)
	go func() {
		serverErrors <- server.Serve(listener)
	}()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := waitForHTTPServer(ctx, server, serverErrors); err != nil {
		t.Fatalf("waitForHTTPServer() = %v, want nil after graceful shutdown", err)
	}

	if err := server.Close(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		t.Errorf("server.Close() = %v", err)
	}
}

func TestNewHTTPServerDoesNotMutateEnvironment(t *testing.T) {
	const address = "localhost:8088"
	t.Setenv("HTTP_ADDR", address)

	_ = newHTTPServer(nil)
	if got := os.Getenv("HTTP_ADDR"); got != address {
		t.Fatalf("HTTP_ADDR changed to %q, want %q", got, address)
	}
}

func TestServeHTTPReturnsListenError(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	server := &http.Server{Addr: listener.Addr().String(), Handler: http.NotFoundHandler()}

	err = serveHTTP(server)
	if err == nil {
		t.Fatal("serveHTTP() returned nil, want listen error")
	}
	if !strings.Contains(err.Error(), "HTTP server") {
		t.Errorf("error %q does not contain HTTP server context", err)
	}
}

func TestWaitForHTTPServerWaitsForActiveRequestsDuringShutdown(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	requestStarted := make(chan struct{})
	releaseRequest := make(chan struct{})
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			close(requestStarted)
			<-releaseRequest
			w.WriteHeader(http.StatusNoContent)
		}),
	}
	serverErrors := make(chan error, 1)
	go func() {
		serverErrors <- server.Serve(listener)
	}()

	clientResult := make(chan error, 1)
	go func() {
		response, requestErr := http.Get("http://" + listener.Addr().String())
		if requestErr != nil {
			clientResult <- requestErr
			return
		}
		response.Body.Close()
		clientResult <- nil
	}()

	select {
	case <-requestStarted:
	case <-time.After(2 * time.Second):
		close(releaseRequest)
		_ = server.Close()
		t.Fatal("HTTP request did not reach handler")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	shutdownResult := make(chan error, 1)
	go func() {
		shutdownResult <- waitForHTTPServer(ctx, server, serverErrors)
	}()

	select {
	case shutdownErr := <-shutdownResult:
		close(releaseRequest)
		t.Fatalf("shutdown returned before active request completed: %v", shutdownErr)
	case <-time.After(50 * time.Millisecond):
	}

	close(releaseRequest)
	select {
	case err := <-clientResult:
		if err != nil {
			t.Errorf("HTTP request failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("active HTTP request did not finish")
	}

	select {
	case err := <-shutdownResult:
		if err != nil {
			t.Errorf("waitForHTTPServer() = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("HTTP server did not shut down")
		_ = server.Close()
	}
}
