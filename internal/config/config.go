package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"go.yaml.in/yaml/v3"
)

const (
	maxConfigBytes   = 64 * 1024
	MaxUsernameBytes = 256
	MaxPasswordBytes = 1024
	StorageMemory    = "memory"
	StorageSQLite    = "sqlite"
)

type Config struct {
	Storage            string `json:"storage" yaml:"storage"`
	DataDir            string `json:"dataDir" yaml:"dataDir"`
	ListenAddress      string `json:"listenAddress" yaml:"listenAddress"`
	SecureCookies      bool   `json:"secureCookies" yaml:"secureCookies"`
	StartAdminUsername string `json:"startAdminUsername" yaml:"startAdminUsername"`
	StartAdminPassword string `json:"-" yaml:"startAdminPassword"`
}

func Load(path string) (Config, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Config{}, errors.New("open configuration file")
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return Config{}, errors.New("stat configuration file")
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return Config{}, errors.New("configuration file must be regular and accessible only to its owner")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxConfigBytes+1))
	if err != nil {
		return Config{}, errors.New("read configuration file")
	}
	if len(data) > maxConfigBytes {
		return Config{}, errors.New("configuration file is too large")
	}

	cfg, err := decode(data)
	if err != nil {
		return Config{}, err
	}
	if cfg.Storage == StorageSQLite {
		if strings.TrimSpace(cfg.DataDir) == "" || strings.ContainsRune(cfg.DataDir, 0) {
			return Config{}, errors.New("dataDir must be a nonempty path for SQLite storage")
		}
		if !filepath.IsAbs(cfg.DataDir) {
			cfg.DataDir = filepath.Join(filepath.Dir(path), cfg.DataDir)
		}
		cfg.DataDir, err = filepath.Abs(cfg.DataDir)
		if err != nil {
			return Config{}, errors.New("resolve dataDir")
		}
	}
	if _, _, err := net.SplitHostPort(cfg.ListenAddress); err != nil {
		return Config{}, errors.New("listenAddress must be a host:port address")
	}
	return cfg, nil
}

func decode(data []byte) (Config, error) {
	cfg := Config{Storage: StorageMemory, ListenAddress: "127.0.0.1:8080"}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var document yaml.Node
	err := decoder.Decode(&document)
	if err == io.EOF {
		return cfg, nil
	}
	if err != nil || len(document.Content) != 1 ||
		document.Content[0].Kind != yaml.MappingNode {
		return Config{}, errors.New("configuration must contain a YAML mapping")
	}
	if err := decoder.Decode(&yaml.Node{}); err != io.EOF {
		return Config{}, errors.New("configuration must contain exactly one YAML document")
	}
	values := document.Content[0].Content
	seen := make(map[string]bool)
	for i := 0; i < len(values); i += 2 {
		key, value := values[i], values[i+1]
		var dest *string
		switch key.Value {
		case "storage":
			dest = &cfg.Storage
		case "dataDir":
			dest = &cfg.DataDir
		case "listenAddress":
			dest = &cfg.ListenAddress
		case "startAdminUsername":
			dest = &cfg.StartAdminUsername
		case "startAdminPassword":
			dest = &cfg.StartAdminPassword
		case "secureCookies":
		default:
			return Config{}, errors.New("unknown configuration parameter")
		}
		if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
			return Config{}, errors.New("configuration parameter names must be strings")
		}
		if seen[key.Value] {
			return Config{}, fmt.Errorf("%s must be specified once", key.Value)
		}
		seen[key.Value] = true
		if dest == nil {
			if value.Kind != yaml.ScalarNode || value.Tag != "!!bool" || value.Decode(&cfg.SecureCookies) != nil {
				return Config{}, errors.New("secureCookies must be a boolean")
			}
			continue
		}
		if (key.Value == "startAdminUsername" || key.Value == "startAdminPassword") && value.Tag == "!!null" {
			continue
		}
		if value.Kind != yaml.ScalarNode || value.Tag != "!!str" {
			return Config{}, fmt.Errorf("%s must be a string", key.Value)
		}
		*dest = value.Value
	}
	// Existing configurations selected SQLite by supplying a data directory.
	if !seen["storage"] && seen["dataDir"] {
		cfg.Storage = StorageSQLite
	}
	switch cfg.Storage {
	case StorageMemory:
		if seen["dataDir"] {
			return Config{}, errors.New("dataDir is only supported with SQLite storage")
		}
	case StorageSQLite:
	default:
		return Config{}, errors.New("storage must be memory or sqlite")
	}
	return cfg, nil
}

// ValidateBootstrap checks values used to create the first administrator.
func (cfg Config) ValidateBootstrap() error {
	for _, field := range []struct {
		name  string
		value string
		limit int
	}{
		{"startAdminUsername", cfg.StartAdminUsername, MaxUsernameBytes},
		{"startAdminPassword", cfg.StartAdminPassword, MaxPasswordBytes},
	} {
		if field.value == "" {
			return fmt.Errorf("%s is required before initial setup", field.name)
		}
		if len(field.value) > field.limit || strings.ContainsAny(field.value, "\r\n\x00") {
			return fmt.Errorf("%s must fit in a single form field of at most %d bytes", field.name, field.limit)
		}
	}
	return nil
}
