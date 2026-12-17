package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func validConfig() Config {
	return Config{
		Capture: CaptureConfig{
			InterfaceName:            "eth0",
			InterfaceType:            "ethernet",
			Snaplen:                  4096,
			Promiscuous:              true,
			PacketTimeoutMs:          250,
			FlowIdleTimeoutSeconds:   45,
			FlowMaxAgeSeconds:        600,
			BatchSendIntervalSeconds: 15,
		},
		GRPC: GRPCConfig{
			ListenAddress: "127.0.0.1:50051",
			ServerAddress: "127.0.0.1:50052",
		},
		Model: ModelConfig{
			ModelPath:       "models/model.onnx",
			ONNXRuntimePath: "lib/onnxruntime.so",
			TokenizerPath:   "models/tokenizer.json",
		},
		ClickHouse: ClickHouseConfig{
			URL: "http://localhost:8123",
		},
	}
}

// createConfigFile creates a config file under the package working directory.
// Load intentionally rejects files located outside the current directory.
func createConfigFile(t *testing.T, content string) string {
	t.Helper()

	dir, err := os.MkdirTemp(".", "config-test-")
	if err != nil {
		t.Fatalf("create temporary config directory: %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("remove temporary config directory: %v", err)
		}
	})

	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config file: %v", err)
	}

	return path
}

func createConfigFileFromValue(t *testing.T, cfg Config) string {
	t.Helper()

	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}

	return createConfigFile(t, string(data))
}

func TestLoadValidConfig(t *testing.T) {
	want := validConfig()
	path := createConfigFileFromValue(t, want)

	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load() returned error: %v", err)
	}

	if !reflect.DeepEqual(got, want) {
		t.Errorf("Load() config mismatch:\n got: %#v\nwant: %#v", got, want)
	}
}

func TestLoadAppliesDefaultValues(t *testing.T) {
	cfg := validConfig()
	cfg.Capture.Snaplen = 0
	cfg.Capture.PacketTimeoutMs = 0
	cfg.Capture.FlowIdleTimeoutSeconds = 0
	cfg.Capture.FlowMaxAgeSeconds = 0
	cfg.Capture.BatchSendIntervalSeconds = 0

	path := createConfigFileFromValue(t, cfg)

	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load() returned error: %v", err)
	}

	if got.Capture.Snaplen != 65535 {
		t.Errorf("Snaplen = %d, want 65535", got.Capture.Snaplen)
	}
	if got.Capture.PacketTimeoutMs != 500 {
		t.Errorf("PacketTimeoutMs = %d, want 500", got.Capture.PacketTimeoutMs)
	}
	if got.Capture.FlowIdleTimeoutSeconds != 30 {
		t.Errorf("FlowIdleTimeoutSeconds = %d, want 30", got.Capture.FlowIdleTimeoutSeconds)
	}
	if got.Capture.FlowMaxAgeSeconds != 300 {
		t.Errorf("FlowMaxAgeSeconds = %d, want 300", got.Capture.FlowMaxAgeSeconds)
	}
	if got.Capture.BatchSendIntervalSeconds != 60 {
		t.Errorf("BatchSendIntervalSeconds = %d, want 60", got.Capture.BatchSendIntervalSeconds)
	}
}

func TestLoadPreservesExplicitValues(t *testing.T) {
	cfg := validConfig()
	path := createConfigFileFromValue(t, cfg)

	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load() returned error: %v", err)
	}

	if !reflect.DeepEqual(got, cfg) {
		t.Errorf("Load() changed explicitly configured values:\n got: %#v\nwant: %#v", got, cfg)
	}
}

func TestLoadMalformedJSON(t *testing.T) {
	path := createConfigFile(t, `{"capture": {`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("Load() expected an error for malformed JSON, got nil")
	}
	if !strings.Contains(err.Error(), "Load:") {
		t.Errorf("Load() error = %q, want error wrapped with Load context", err)
	}
}

func TestLoadWrongJSONFieldType(t *testing.T) {
	path := createConfigFile(t, `{
		"capture": {"snaplen": "not-a-number"},
		"grpc": {},
		"model": {},
		"clickhouse": {}
	}`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("Load() expected a JSON type error, got nil")
	}
}

func TestLoadRejectsInvalidConfiguration(t *testing.T) {
	cfg := validConfig()
	cfg.Capture.InterfaceType = "unsupported"
	path := createConfigFileFromValue(t, cfg)

	_, err := Load(path)
	if err == nil {
		t.Fatal("Load() expected a validation error, got nil")
	}
	if !strings.Contains(err.Error(), "capture.interface_type") {
		t.Errorf("Load() error = %q, want interface type validation error", err)
	}
}

func TestLoadMissingFile(t *testing.T) {
	dir, err := os.MkdirTemp(".", "config-test-missing-")
	if err != nil {
		t.Fatalf("create temporary directory: %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("remove temporary directory: %v", err)
		}
	})

	missingPath := filepath.Join(dir, "missing.json")
	_, err = Load(missingPath)
	if err == nil {
		t.Fatal("Load() expected an error for a missing file, got nil")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Load() error = %v, want an error wrapping os.ErrNotExist", err)
	}
}

func TestLoadRejectsPathOutsideWorkingDirectory(t *testing.T) {
	dir := t.TempDir()
	outsidePath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(outsidePath, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("write external config file: %v", err)
	}

	_, err := Load(outsidePath)
	if err == nil {
		t.Fatal("Load() expected an error for a file outside the working directory, got nil")
	}
	if !strings.Contains(err.Error(), "outside allowed directory") {
		t.Errorf("Load() error = %q, want outside-directory error", err)
	}
}

func TestValidateConfigAcceptsSupportedInterfaceTypes(t *testing.T) {
	for _, interfaceType := range []string{"wifi", "ethernet"} {
		t.Run(interfaceType, func(t *testing.T) {
			cfg := validConfig()
			cfg.Capture.InterfaceType = interfaceType

			if err := validateConfig(cfg); err != nil {
				t.Errorf("validateConfig() returned error for %q: %v", interfaceType, err)
			}
		})
	}
}

func TestValidateConfigRejectsInvalidFields(t *testing.T) {
	tests := []struct {
		name        string
		mutate      func(*Config)
		wantErrText string
	}{
		{
			name: "empty interface type",
			mutate: func(cfg *Config) {
				cfg.Capture.InterfaceType = ""
			},
			wantErrText: "capture.interface_type",
		},
		{
			name: "unsupported interface type",
			mutate: func(cfg *Config) {
				cfg.Capture.InterfaceType = "bluetooth"
			},
			wantErrText: "capture.interface_type",
		},
		{
			name: "missing gRPC listen address",
			mutate: func(cfg *Config) {
				cfg.GRPC.ListenAddress = ""
			},
			wantErrText: "GRPC paths must be configured",
		},
		{
			name: "missing gRPC server address",
			mutate: func(cfg *Config) {
				cfg.GRPC.ServerAddress = ""
			},
			wantErrText: "GRPC paths must be configured",
		},
		{
			name: "missing model path",
			mutate: func(cfg *Config) {
				cfg.Model.ModelPath = ""
			},
			wantErrText: "model paths must be configured",
		},
		{
			name: "missing ONNX Runtime path",
			mutate: func(cfg *Config) {
				cfg.Model.ONNXRuntimePath = ""
			},
			wantErrText: "model paths must be configured",
		},
		{
			name: "missing tokenizer path",
			mutate: func(cfg *Config) {
				cfg.Model.TokenizerPath = ""
			},
			wantErrText: "model paths must be configured",
		},
		{
			name: "missing ClickHouse URL",
			mutate: func(cfg *Config) {
				cfg.ClickHouse.URL = ""
			},
			wantErrText: "clickhouse.url is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validConfig()
			tt.mutate(&cfg)

			err := validateConfig(cfg)
			if err == nil {
				t.Fatal("validateConfig() expected an error, got nil")
			}
			if !strings.Contains(err.Error(), tt.wantErrText) {
				t.Errorf("validateConfig() error = %q, want it to contain %q", err, tt.wantErrText)
			}
		})
	}
}

func TestApplyDefaults(t *testing.T) {
	t.Run("sets defaults for zero values", func(t *testing.T) {
		fullConfig := Config{}
		applyDefaults(&fullConfig)

		want := CaptureConfig{
			Snaplen:                  65535,
			PacketTimeoutMs:          500,
			FlowIdleTimeoutSeconds:   30,
			FlowMaxAgeSeconds:        300,
			BatchSendIntervalSeconds: 60,
		}
		if !reflect.DeepEqual(fullConfig.Capture, want) {
			t.Errorf("defaults = %#v, want %#v", fullConfig.Capture, want)
		}
	})

	t.Run("does not replace non-zero values", func(t *testing.T) {
		cfg := validConfig()
		before := cfg.Capture

		applyDefaults(&cfg)

		if !reflect.DeepEqual(cfg.Capture, before) {
			t.Errorf("applyDefaults() changed non-zero values:\n got: %#v\nwant: %#v", cfg.Capture, before)
		}
	})
}

func TestReadConfig(t *testing.T) {
	const content = `{"key":"value"}`
	path := createConfigFile(t, content)

	got, err := readConfig(path)
	if err != nil {
		t.Fatalf("readConfig() returned error: %v", err)
	}
	if string(got) != content {
		t.Errorf("readConfig() = %q, want %q", got, content)
	}
}

func TestReadConfigReturnsErrorForDirectory(t *testing.T) {
	dir, err := os.MkdirTemp(".", "config-test-directory-")
	if err != nil {
		t.Fatalf("create temporary directory: %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("remove temporary directory: %v", err)
		}
	})

	_, err = readConfig(dir)
	if err == nil {
		t.Fatal("readConfig() expected an error when the path points to a directory, got nil")
	}
	if !strings.Contains(err.Error(), "read file") {
		t.Errorf("readConfig() error = %q, want file-read error", err)
	}
}

func TestReadConfigRejectsParentTraversal(t *testing.T) {
	dir, err := os.MkdirTemp("..", "config-test-outside-")
	if err != nil {
		t.Fatalf("create directory outside package working directory: %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("remove external temporary directory: %v", err)
		}
	})

	outsidePath := filepath.Join(dir, "outside-config.json")
	if err := os.WriteFile(outsidePath, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("write external config file: %v", err)
	}

	relativePath, err := filepath.Rel(".", outsidePath)
	if err != nil {
		t.Fatalf("make external path relative: %v", err)
	}
	_, err = readConfig(relativePath)
	if err == nil {
		t.Fatal("readConfig() expected an error for parent-directory traversal, got nil")
	}
	if !strings.Contains(err.Error(), "outside allowed directory") {
		t.Errorf("readConfig() error = %q, want outside-directory error", err)
	}
}

func TestResolveConfigPath(t *testing.T) {
	root := t.TempDir()
	insideDir := filepath.Join(root, "nested")
	if err := os.Mkdir(insideDir, 0o700); err != nil {
		t.Fatalf("create nested directory: %v", err)
	}
	insideFile := filepath.Join(insideDir, "config.json")
	if err := os.WriteFile(insideFile, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("create config file: %v", err)
	}

	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "config.json")
	if err := os.WriteFile(outsideFile, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("create external config file: %v", err)
	}

	tests := []struct {
		name    string
		path    string
		want    string
		wantErr bool
	}{
		{
			name: "file inside config directory",
			path: insideFile,
			want: insideFile,
		},
		{
			name:    "file outside config directory",
			path:    outsideFile,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveConfigPath(root, tt.path)
			if tt.wantErr {
				if err == nil {
					t.Fatal("resolveConfigPath() expected an error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveConfigPath() returned error: %v", err)
			}
			if got != tt.want {
				t.Errorf("resolveConfigPath() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestResolveConfigPathRejectsMissingConfigDirectory(t *testing.T) {
	missingRoot := filepath.Join(t.TempDir(), "missing-root")
	targetDir := t.TempDir()
	target := filepath.Join(targetDir, "config.json")
	if err := os.WriteFile(target, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("create target config file: %v", err)
	}

	_, err := resolveConfigPath(missingRoot, target)
	if err == nil {
		t.Fatal("resolveConfigPath() expected an error for a missing config directory, got nil")
	}
	if !strings.Contains(err.Error(), "resolve config directory symlinks") {
		t.Errorf("resolveConfigPath() error = %q, want config-directory resolution error", err)
	}
}

func TestResolveConfigPathRejectsMissingFile(t *testing.T) {
	root := t.TempDir()
	missingFile := filepath.Join(root, "missing.json")

	_, err := resolveConfigPath(root, missingFile)
	if err == nil {
		t.Fatal("resolveConfigPath() expected an error for a missing file, got nil")
	}
	if !strings.Contains(err.Error(), "resolve config file symlinks") {
		t.Errorf("resolveConfigPath() error = %q, want file symlink resolution error", err)
	}
}

func TestResolveConfigPathRejectsSiblingWithSimilarPrefix(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "config")
	sibling := filepath.Join(parent, "config-backup")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatalf("create config root: %v", err)
	}
	if err := os.Mkdir(sibling, 0o700); err != nil {
		t.Fatalf("create sibling directory: %v", err)
	}

	target := filepath.Join(sibling, "config.json")
	if err := os.WriteFile(target, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("create sibling config file: %v", err)
	}

	if _, err := resolveConfigPath(root, target); err == nil {
		t.Fatal("resolveConfigPath() accepted a sibling directory with a similar prefix")
	}
}

func TestResolveConfigPathSymlinks(t *testing.T) {
	root := t.TempDir()
	outsideDir := t.TempDir()

	insideTarget := filepath.Join(root, "target.json")
	outsideTarget := filepath.Join(outsideDir, "target.json")
	for _, path := range []string{insideTarget, outsideTarget} {
		if err := os.WriteFile(path, []byte(`{}`), 0o600); err != nil {
			t.Fatalf("create symlink target %q: %v", path, err)
		}
	}

	insideLink := filepath.Join(root, "inside-link.json")
	if err := os.Symlink(insideTarget, insideLink); err != nil {
		t.Skipf("symbolic links are unavailable: %v", err)
	}

	outsideLink := filepath.Join(root, "outside-link.json")
	if err := os.Symlink(outsideTarget, outsideLink); err != nil {
		t.Fatalf("create external symbolic link: %v", err)
	}

	got, err := resolveConfigPath(root, insideLink)
	if err != nil {
		t.Fatalf("resolveConfigPath() rejected an internal symlink: %v", err)
	}
	if got != insideTarget {
		t.Errorf("resolved internal symlink = %q, want %q", got, insideTarget)
	}

	if _, err := resolveConfigPath(root, outsideLink); err == nil {
		t.Error("resolveConfigPath() accepted a symlink pointing outside the allowed directory")
	}
}

func TestIsPathInside(t *testing.T) {
	root := filepath.Join(t.TempDir(), "config-root")

	tests := []struct {
		name   string
		target string
		want   bool
	}{
		{name: "root itself", target: root, want: true},
		{name: "nested file", target: filepath.Join(root, "nested", "config.json"), want: true},
		{name: "parent directory", target: filepath.Dir(root), want: false},
		{name: "parent traversal", target: filepath.Join(root, "..", "outside.json"), want: false},
		{name: "sibling with common prefix", target: root + "-backup/config.json", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := isPathInside(root, tt.target)
			if err != nil {
				t.Fatalf("isPathInside() returned error: %v", err)
			}
			if got != tt.want {
				t.Errorf("isPathInside(%q, %q) = %t, want %t", root, tt.target, got, tt.want)
			}
		})
	}
}
