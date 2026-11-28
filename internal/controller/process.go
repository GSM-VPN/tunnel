package controller

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
)

// CoreCommand describes one Rust Core child process.
type CoreCommand struct {
	BinaryPath string
	Args       []string
	SocketPath string
	MaxPeers   uint32
	Env        []string
}

// StartCore starts a Rust Core process with its IPC configuration in the
// environment. Data packets remain inside the child process.
func StartCore(ctx context.Context, config CoreCommand) (CoreProcess, error) {
	if config.BinaryPath == "" {
		return nil, errors.New("core binary path is required")
	}
	if config.SocketPath == "" {
		return nil, errors.New("core socket path is required")
	}
	if config.MaxPeers == 0 {
		config.MaxPeers = 216
	}
	// A socket left by a previous Core must not be mistaken for a ready one.
	if info, err := os.Lstat(config.SocketPath); err == nil && info.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(config.SocketPath)
	}
	command := exec.CommandContext(ctx, config.BinaryPath, config.Args...)
	// The Gateway secret belongs to the service plane and never reaches Core.
	inherited := slices.DeleteFunc(os.Environ(), func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		return strings.EqualFold(name, GatewaySharedSecretEnv)
	})
	command.Env = append(inherited, config.Env...)
	command.Env = append(command.Env,
		"TUNNEL_CORE_IPC_SOCKET="+config.SocketPath,
		"TUNNEL_CORE_MAX_PEERS="+strconv.FormatUint(uint64(config.MaxPeers), 10),
	)
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	// The pipe stays open while this process lives, so a Core cannot outlive a
	// killed Controller and keep the UDP port and tunnel adapter.
	if _, err := command.StdinPipe(); err != nil {
		return nil, fmt.Errorf("start tunnel core: %w", err)
	}
	command.Env = append(command.Env, "TUNNEL_CORE_EXIT_ON_STDIN_CLOSE=1")
	if err := command.Start(); err != nil {
		return nil, fmt.Errorf("start tunnel core: %w", err)
	}
	return &childProcess{command: command}, nil
}

type childProcess struct {
	command *exec.Cmd
}

func (process *childProcess) Wait() error {
	return process.command.Wait()
}

func (process *childProcess) Stop() error {
	if process.command.Process == nil {
		return nil
	}
	if err := process.command.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	return nil
}
