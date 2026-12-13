package config

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

type Config struct {
	Capture    CaptureConfig    `json:"capture"`
	GRPC       GRPCConfig       `json:"grpc"`
	Model      ModelConfig      `json:"model"`
	ClickHouse ClickHouseConfig `json:"clickhouse"`
}

type CaptureConfig struct {
	InterfaceName      string `json:"interface_name"`
	InterfaceType      string `json:"interface_type"` // wifi/ethernet
	Promiscuous        bool   `json:"promiscuous"`
	IdleTimeout        string `json:"idle_timeout"`
	SweepInterval      string `json:"sweep_interval"`
	BatchFlushInterval string `json:"batch_flush_interval"`
	MaxFlows           int    `json:"max_flows"`
}

type GRPCConfig struct {
	ListenAddress string `json:"listen_address"`
	ServerAddress string `json:"server_address"`
}

type ModelConfig struct {
	ModelPath          string `json:"model_path"`
	TokenizerVocabPath string `json:"tokenizer_vocab_path"`
	ONNXRuntimePath    string `json:"onnxruntime_lib_path"`
	InputName          string `json:"input_name"`
	OutputName         string `json:"output_name"`
	BatchSize          int    `json:"batch_size"`
	SequenceLength     int    `json:"sequence_length"`
	TokenizerLowerCase bool   `json:"tokenizer_lower_case"`
}

type ClickHouseConfig struct {
	URL string `json:"url"`
}

type Durations struct {
	IdleTimeout        time.Duration
	SweepInterval      time.Duration
	BatchFlushInterval time.Duration
}

func Load(path string) (Config, Durations, error) {
	var cfg Config
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, Durations{}, fmt.Errorf("Load: read config: %w", err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, Durations{}, fmt.Errorf("Load: parse config: %w", err)
	}

	idle, err := time.ParseDuration(cfg.Capture.IdleTimeout)
	if err != nil {
		return cfg, Durations{}, fmt.Errorf("Load: capture.idle_timeout: %w", err)
	}
	sweep, err := time.ParseDuration(cfg.Capture.SweepInterval)
	if err != nil {
		return cfg, Durations{}, fmt.Errorf("Load: capture.sweep_interval: %w", err)
	}
	flush, err := time.ParseDuration(cfg.Capture.BatchFlushInterval)
	if err != nil {
		return cfg, Durations{}, fmt.Errorf("Load: capture.batch_flush_interval: %w", err)
	}

	if cfg.Capture.InterfaceType != "wifi" && cfg.Capture.InterfaceType != "ethernet" {
		return cfg, Durations{}, fmt.Errorf("Load: capture.interface_type must be wifi or ethernet")
	}
	if cfg.Capture.MaxFlows <= 0 {
		cfg.Capture.MaxFlows = 100000
	}
	if cfg.GRPC.ListenAddress == "" {
		cfg.GRPC.ListenAddress = ":50051"
	}
	if cfg.GRPC.ServerAddress == "" {
		cfg.GRPC.ServerAddress = "127.0.0.1:50051"
	}
	if cfg.Model.InputName == "" {
		cfg.Model.InputName = "input.1"
	}
	if cfg.Model.OutputName == "" {
		cfg.Model.OutputName = "1532"
	}
	if cfg.Model.BatchSize == 0 {
		cfg.Model.BatchSize = 512
	}
	if cfg.Model.SequenceLength == 0 {
		cfg.Model.SequenceLength = 59
	}
	if cfg.Model.BatchSize != 512 || cfg.Model.SequenceLength != 59 {
		return cfg,
			Durations{},
			fmt.Errorf("Load: this ONNX model expects batch_size=512 and sequence_length=59")
	}
	if cfg.Model.ModelPath == "" ||
		cfg.Model.TokenizerVocabPath == "" ||
		cfg.Model.ONNXRuntimePath == "" {
		return cfg, Durations{}, fmt.Errorf("Load: model paths must be configured")
	}
	if cfg.ClickHouse.URL == "" {
		return cfg, Durations{}, fmt.Errorf("Load: clickhouse.url is required")
	}

	return cfg, Durations{IdleTimeout: idle, SweepInterval: sweep, BatchFlushInterval: flush}, nil
}
