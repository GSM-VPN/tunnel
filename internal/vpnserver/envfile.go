package vpnserver

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// LoadEnvFile sets the variables of a `.env` file that the process environment
// does not already define. A missing file is not an error.
func LoadEnvFile(path string) error {
	content, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	// Editors on Windows may save a byte order mark.
	for line := range strings.Lines(strings.TrimPrefix(string(content), "\ufeff")) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, found := strings.Cut(strings.TrimPrefix(line, "export "), "=")
		if !found {
			continue
		}
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		if _, defined := os.LookupEnv(name); defined || name == "" {
			continue
		}
		if err := os.Setenv(name, value); err != nil {
			return fmt.Errorf("set %s from %s: %w", name, path, err)
		}
	}
	return nil
}

// PrepareEnvironment fills in what a deployment may leave out: the Core binary
// and IPC address, the variable names of the former WireGuard server, and the
// server key, which is created on first start.
func PrepareEnvironment(directory string) error {
	core := "tunnel-core"
	socket := "/run/gsm-tunnel/core.sock"
	if runtime.GOOS == "windows" {
		core += ".exe"
		socket = "gsm-tunnel-core"
	}
	setDefault := func(name, value string) error {
		if strings.TrimSpace(os.Getenv(name)) != "" || value == "" {
			return nil
		}
		return os.Setenv(name, value)
	}
	if err := errors.Join(
		setDefault("TUNNEL_CORE_BINARY", filepath.Join(directory, core)),
		setDefault("TUNNEL_CORE_IPC_SOCKET", socket),
		setDefault("SERVER_IP", strings.TrimSpace(os.Getenv("PUBLIC_SERVER_IP"))),
	); err != nil {
		return err
	}
	if strings.TrimSpace(os.Getenv("SERVER_PRIVATE_KEY")) != "" {
		return nil
	}
	path := strings.TrimSpace(os.Getenv("SERVER_PRIVATE_KEY_FILE"))
	if path == "" {
		return nil
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(directory, path)
	}
	key, err := readOrCreateKey(path)
	if err != nil {
		return err
	}
	return os.Setenv("SERVER_PRIVATE_KEY", key)
}

func readOrCreateKey(path string) (string, error) {
	content, err := os.ReadFile(path)
	if err == nil {
		return strings.TrimSpace(string(content)), nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("read server key: %w", err)
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	key := base64.StdEncoding.EncodeToString(raw)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", fmt.Errorf("create server key directory: %w", err)
	}
	// O_EXCL: never overwrite a key that appeared in the meantime.
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("create server key: %w", err)
	}
	_, err = file.WriteString(key)
	if err := errors.Join(err, file.Close()); err != nil {
		return "", fmt.Errorf("write server key: %w", err)
	}
	return key, nil
}
