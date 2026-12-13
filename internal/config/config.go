package config

import (
	"encoding/json"
	"fmt"
	"os"
)

type Config struct {
	Capture    CaptureConfig    `json:"capture"`
	GRPC       GRPCConfig       `json:"grpc"`
	Model      ModelConfig      `json:"model"`
	ClickHouse ClickHouseConfig `json:"clickhouse"`
}

type CaptureConfig struct {
	InterfaceName            string `json:"interface_name"`
	InterfaceType            string `json:"interface_type"` // wifi/ethernet
	Snaplen                  int32  `json:"snaplen"`
	Promiscuous              bool   `json:"promiscuous"`
	PacketTimeoutMs          int64  `json:"packet_timeout_ms"`
	FlowIdleTimeoutSeconds   int64  `json:"flow_idle_timeout_seconds"`
	FlowMaxAgeSeconds        int64  `json:"flow_max_age_seconds"`
	BatchSendIntervalSeconds int64  `json:"batch_send_interval_seconds"`
}

type GRPCConfig struct {
	ListenAddress string `json:"listen_address"`
	ServerAddress string `json:"server_address"`
}

type ModelConfig struct {
	ModelPath          string `json:"model_path"`
	ONNXRuntimePath    string `json:"onnxruntime_lib_path"`
	TokenizerPath      string `json:"tokenizer_path"`
	TokenizerLowerCase bool   `json:"tokenizer_lower_case"`
}

type ClickHouseConfig struct {
	URL string `json:"url"`
}

func Load(path string) (Config, error) {
	var cfg Config
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("Load: read config: %w", err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("Load: parse config: %w", err)
	}

	if cfg.Capture.InterfaceType != "wifi" && cfg.Capture.InterfaceType != "ethernet" {
		return cfg, fmt.Errorf("Load: capture.interface_type must be wifi or ethernet")
	}
	if cfg.Capture.Snaplen == 0 {
		cfg.Capture.Snaplen = 65535
	}
	if cfg.Capture.PacketTimeoutMs == 0 {
		cfg.Capture.PacketTimeoutMs = 500
	}
	if cfg.Capture.FlowIdleTimeoutSeconds == 0 {
		cfg.Capture.FlowIdleTimeoutSeconds = 30
	}
	if cfg.Capture.FlowMaxAgeSeconds == 0 {
		cfg.Capture.FlowMaxAgeSeconds = 300
	}

	if cfg.Capture.BatchSendIntervalSeconds == 0 {
		cfg.Capture.BatchSendIntervalSeconds = 60
	}

	if cfg.GRPC.ListenAddress == "" {
		cfg.GRPC.ListenAddress = ":50051"
	}
	if cfg.GRPC.ServerAddress == "" {
		cfg.GRPC.ServerAddress = "127.0.0.1:50051"
	}

	if cfg.Model.ModelPath == "" ||
		cfg.Model.TokenizerPath == "" ||
		cfg.Model.ONNXRuntimePath == "" {
		return cfg, fmt.Errorf("Load: model paths must be configured")
	}
	if cfg.ClickHouse.URL == "" {
		return cfg, fmt.Errorf("Load: clickhouse.url is required")
	}

	return cfg, nil
}
