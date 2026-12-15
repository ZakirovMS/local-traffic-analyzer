package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	lta "github.com/ZakirovMS/local-traffic-analyzer/gen/proto/lta/v1"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/config"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/service"
	"github.com/ZakirovMS/local-traffic-analyzer/internal/sniffer"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func main() {
	configPath := flag.String("config", "config.json", "path to config.json")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatal(err)
	}

	device, err := sniffer.SelectInterface(cfg.Capture.InterfaceName, cfg.Capture.InterfaceType)
	if err != nil {
		log.Fatal(err)
	}

	exitCode := 0
	defer func() {
		if exitCode != 0 {
			os.Exit(exitCode)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	conn, err := grpc.NewClient(cfg.GRPC.ServerAddress,
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Printf("connect to analyzer %q: %v", cfg.GRPC.ServerAddress, err)
		exitCode = 1
		return
	}
	defer func() {
		if err := conn.Close(); err != nil {
			log.Printf("close analyzer connection: %v", err)
			exitCode = 1
		}
	}()

	client := lta.NewLtaServiceClient(conn)
	err = sniffer.Capture(ctx, device, cfg.Capture, service.NewLtaLogSender(client))
	if err != nil {
		log.Printf("%v", err)
		exitCode = 1
	}
}
