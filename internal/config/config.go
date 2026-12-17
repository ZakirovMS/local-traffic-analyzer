package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type Config struct {
	HTTP       HTTPConfig       `json:"http"`
	Capture    CaptureConfig    `json:"capture"`
	GRPC       GRPCConfig       `json:"grpc"`
	Model      ModelConfig      `json:"model"`
	ClickHouse ClickHouseConfig `json:"clickhouse"`
}

type HTTPConfig struct {
	ListenAddress string `json:"listen_address"`
}

type CaptureConfig struct {
	InterfaceName            string `json:"interface_name"`
	InterfaceType            string `json:"interface_type"`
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
	ModelPath       string `json:"model_path"`
	ONNXRuntimePath string `json:"onnxruntime_lib_path"`
	TokenizerPath   string `json:"tokenizer_path"`
}

type ClickHouseConfig struct {
	URL string `json:"url"`
}

func Load(path string) (Config, error) {
	cfg, err := loadConfig(path)
	if err != nil {
		return cfg, fmt.Errorf("Load: %w", err)
	}

	if err := validateConfig(cfg); err != nil {
		return cfg, fmt.Errorf("Load: %w", err)
	}

	return cfg, nil
}

func LoadAPI(path string) (Config, error) {
	cfg, err := loadConfig(path)
	if err != nil {
		return cfg, fmt.Errorf("LoadAPI: %w", err)
	}

	if err := validateAPIConfig(cfg); err != nil {
		return cfg, fmt.Errorf("LoadAPI: %w", err)
	}

	return cfg, nil
}

func loadConfig(path string) (Config, error) {
	var cfg Config

	data, err := readConfig(path)
	if err != nil {
		return cfg, err
	}

	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("unmarshal config: %w", err)
	}

	applyDefaults(&cfg)

	return cfg, nil
}

func applyDefaults(cfg *Config) {
	if cfg.HTTP.ListenAddress == "" {
		cfg.HTTP.ListenAddress = ":8080"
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
}

func validateAPIConfig(cfg Config) error {
	if cfg.HTTP.ListenAddress == "" {
		return errors.New("validateAPIConfig: http.listen_address is required")
	}

	if cfg.ClickHouse.URL == "" {
		return errors.New("validateAPIConfig: clickhouse.url is required")
	}

	return nil
}

func validateConfig(cfg Config) error {
	if cfg.Capture.InterfaceType != "wifi" &&
		cfg.Capture.InterfaceType != "ethernet" {
		return errors.New("validateConfig: capture.interface_type must be wifi or ethernet")
	}

	if cfg.GRPC.ListenAddress == "" ||
		cfg.GRPC.ServerAddress == "" {
		return errors.New("validateConfig: GRPC paths must be configured")
	}

	if cfg.Model.ModelPath == "" ||
		cfg.Model.TokenizerPath == "" ||
		cfg.Model.ONNXRuntimePath == "" {
		return errors.New("validateConfig: model paths must be configured")
	}

	if cfg.ClickHouse.URL == "" {
		return errors.New("validateConfig: clickhouse.url is required")
	}

	return nil
}

func readConfig(path string) ([]byte, error) {
	configDir, err := filepath.Abs(".")
	if err != nil {
		return nil, fmt.Errorf("readConfig: resolve config directory: %w", err)
	}

	resolvedPath, err := resolveConfigPath(configDir, path)
	if err != nil {
		return nil, fmt.Errorf("readConfig: %w", err)
	}

	data, err := os.ReadFile(resolvedPath) // #nosec G304 -- path is validated by resolveConfigPath
	if err != nil {
		return nil, fmt.Errorf("readConfig: read file: %w", err)
	}

	return data, nil
}

func resolveConfigPath(configDir, path string) (string, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolveConfigPath: resolve path: %w", err)
	}

	resolvedDir, err := filepath.EvalSymlinks(configDir)
	if err != nil {
		return "", fmt.Errorf("resolveConfigPath: resolve config directory symlinks: %w", err)
	}

	resolvedPath, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		return "", fmt.Errorf("resolveConfigPath: resolve config file symlinks: %w", err)
	}

	inside, err := isPathInside(resolvedDir, resolvedPath)
	if err != nil {
		return "", fmt.Errorf("resolveConfigPath: check config path: %w", err)
	}

	if !inside {
		return "", errors.New("resolveConfigPath: config path is outside allowed directory")
	}

	return resolvedPath, nil
}

func isPathInside(root, target string) (bool, error) {
	relPath, err := filepath.Rel(root, target)
	if err != nil {
		return false, fmt.Errorf("isPathInside: %w", err)
	}

	if relPath == "." {
		return true, nil
	}

	if relPath == ".." ||
		filepath.IsAbs(relPath) ||
		strings.HasPrefix(relPath, ".."+string(filepath.Separator)) {
		return false, nil
	}

	return true, nil
}
