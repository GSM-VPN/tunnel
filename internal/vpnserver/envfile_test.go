package vpnserver

import (
	"os"
	"path/filepath"
	"testing"
)

// unset removes a variable for the duration of a test.
func unset(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		t.Setenv(name, "")
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
}

func TestEnvFileDoesNotOverrideTheEnvironment(t *testing.T) {
	unset(t, "GSM_TEST_QUOTED", "GSM_TEST_SPACED")
	t.Setenv("GSM_TEST_DEFINED", "process")
	path := filepath.Join(t.TempDir(), ".env")
	content := "\ufeff# comment\r\nGSM_TEST_QUOTED=\"C:\\Program Files\\x\"\r\nGSM_TEST_SPACED=https://gateway \r\nGSM_TEST_DEFINED=file\r\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := LoadEnvFile(path); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"GSM_TEST_QUOTED":  `C:\Program Files\x`,
		"GSM_TEST_SPACED":  "https://gateway",
		"GSM_TEST_DEFINED": "process",
	} {
		if got := os.Getenv(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if err := LoadEnvFile(filepath.Join(t.TempDir(), "absent")); err != nil {
		t.Fatal(err)
	}
}

func TestPreparedEnvironmentCreatesAndKeepsTheServerKey(t *testing.T) {
	unset(t, "SERVER_PRIVATE_KEY", "SERVER_IP", "TUNNEL_CORE_BINARY", "TUNNEL_CORE_IPC_SOCKET")
	t.Setenv("PUBLIC_SERVER_IP", "192.0.2.7")
	t.Setenv("SERVER_PRIVATE_KEY_FILE", ".data/server-private.key")
	directory := t.TempDir()
	if err := PrepareEnvironment(directory); err != nil {
		t.Fatal(err)
	}
	first := os.Getenv("SERVER_PRIVATE_KEY")
	if _, err := publicKeyFromEnvironment(first); err != nil || first == "" {
		t.Fatalf("no usable key was created: %v", err)
	}
	if os.Getenv("SERVER_IP") != "192.0.2.7" || os.Getenv("TUNNEL_CORE_BINARY") == "" {
		t.Fatal("defaults were not applied")
	}
	unset(t, "SERVER_PRIVATE_KEY")
	if err := PrepareEnvironment(directory); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("SERVER_PRIVATE_KEY") != first {
		t.Fatal("the key changed on restart")
	}
}
