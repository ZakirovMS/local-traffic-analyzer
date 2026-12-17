package main

import (
	"context"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	lta "github.com/ZakirovMS/local-traffic-analyzer/gen/proto/lta/v1"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/config"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/model"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/service"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/storage"
	"google.golang.org/grpc"
)

func main() {
	configPath := flag.String("config", "config.json", "path to config.json")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Printf("load config: %v", err)
		return
	}

	engine, err := model.NewEngine(
		cfg.Model.ONNXRuntimePath,
		cfg.Model.ModelPath,
		cfg.Model.TokenizerPath,
	)
	if err != nil {
		log.Printf("initialize model: %v", err)
		return
	}
	defer engine.Close()

	startupCtx, cancel := context.WithTimeout(
		context.Background(),
		15*time.Second,
	)

	conn, err := storage.NewClickHouseConn(startupCtx, cfg.ClickHouse.URL)
	cancel()

	if err != nil {
		log.Printf("connect to ClickHouse: %v", err)
		return
	}

	defer func() {
		if err := (*conn).Close(); err != nil {
			log.Printf("close ClickHouse connection: %v", err)
		}
	}()

	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stop()

	var lc net.ListenConfig

	listener, err := lc.Listen(ctx, "tcp", cfg.GRPC.ListenAddress)
	if err != nil {
		log.Printf("listen on %s: %v", cfg.GRPC.ListenAddress, err)
		return
	}

	grpcServer := grpc.NewServer(
		grpc.MaxRecvMsgSize(4 * 1024 * 1024),
	)

	lta.RegisterLtaServiceServer(
		grpcServer,
		service.NewLtaServer(engine, conn),
	)

	go func() {
		<-ctx.Done()
		grpcServer.GracefulStop()
	}()

	if err := grpcServer.Serve(listener); err != nil && ctx.Err() == nil {
		log.Printf("gRPC server failed: %v", err)
	}
}
