//go:build e2e && linux

package controller

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/GSM-VPN/tunnel/internal/protocol"
)

const (
	serverNamespace = "gsm-e2e-server"
	clientNamespace = "gsm-e2e-client"
)

// TestEncryptedTunnelBetweenNamespaces runs the real Core and client binaries
// in two network namespaces joined by a virtual Ethernet pair, and sends
// traffic through their TUN devices. It needs root.
func TestEncryptedTunnelBetweenNamespaces(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("creating network namespaces requires root")
	}
	core := os.Getenv(TunnelCoreBinaryEnv)
	client := os.Getenv("TUNNEL_CLIENT_BINARY")
	if core == "" || client == "" {
		t.Skipf("set %s and TUNNEL_CLIENT_BINARY", TunnelCoreBinaryEnv)
	}
	setUpNamespaces(t)

	serverPrivate, serverPublic := newKeyPair(t)
	clientPrivate, clientPublic := newKeyPair(t)

	socket := fmt.Sprintf("/tmp/gsm-e2e-%d.sock", os.Getpid())
	t.Cleanup(func() { _ = os.Remove(socket) })
	server := exec.Command("ip", "netns", "exec", serverNamespace, core)
	server.Env = append(os.Environ(),
		"SERVER_PRIVATE_KEY="+base64.StdEncoding.EncodeToString(serverPrivate),
		"TUNNEL_CORE_IPC_SOCKET="+socket,
	)
	server.Stdout, server.Stderr = os.Stdout, os.Stderr
	startProcess(t, server)

	management := Client{SocketPath: socket, Timeout: 5 * time.Second}
	waitFor(t, "management socket", 5*time.Second, func() bool { _, err := os.Stat(socket); return err == nil })
	peer := protocol.PeerRegistration{
		PeerID: 1, UserID: "e2e", IPv4: [4]byte{10, 80, 0, 2}, HasIPv4: true,
		ExpiresAt: time.Now().Add(time.Hour),
	}
	copy(peer.PublicKey[:], clientPublic)
	synchronizer := CoreSynchronizer{Client: management}
	desired := NewCoreDesiredState()
	desired.SetConfiguration(protocol.NetworkConfiguration{UDPPort: 51820, MTU: 1400})
	desired.RegisterPeer(peer)
	if err := synchronizer.Synchronize(context.Background(), desired); err != nil {
		t.Fatalf("configure Core: %v", err)
	}

	// Full-tunnel routes exercise the endpoint exception.
	tunnel := exec.Command("ip", "netns", "exec", clientNamespace, client)
	input, err := tunnel.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := tunnel.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	tunnel.Stderr = os.Stderr
	startProcess(t, tunnel)
	lines := readLines(output)
	_, err = fmt.Fprintf(input,
		"private_key=%s\nserver_public_key=%s\nendpoint=192.0.2.1:51820\naddress=10.80.0.2/32\nroutes=0.0.0.0/1,128.0.0.0/1\n\n",
		base64.StdEncoding.EncodeToString(clientPrivate), base64.StdEncoding.EncodeToString(serverPublic))
	if err != nil {
		t.Fatal(err)
	}
	expectLine(t, lines, "state connected", 15*time.Second)

	run(t, "ip", "netns", "exec", clientNamespace, "ping", "-c", "3", "-W", "2", "10.80.0.1")
	run(t, "ip", "netns", "exec", serverNamespace, "ping", "-c", "3", "-W", "2", "10.80.0.2")
	// The largest packet that fits the tunnel MTU of 1360 bytes.
	run(t, "ip", "netns", "exec", clientNamespace, "ping", "-c", "2", "-W", "2", "-M", "do", "-s", "1332", "10.80.0.1")

	if _, err := management.RemovePeer(100, peer.PeerID); err != nil {
		t.Fatalf("revoke peer: %v", err)
	}
	expectLine(t, lines, "state reconnecting", 10*time.Second)
	if exec.Command("ip", "netns", "exec", clientNamespace, "ping", "-c", "2", "-W", "1", "10.80.0.1").Run() == nil {
		t.Fatal("a revoked peer still reaches the server")
	}

	if _, err := io.WriteString(input, "stop\n"); err != nil {
		t.Fatal(err)
	}
	expectLine(t, lines, "state stopped", 10*time.Second)
	routes := run(t, "ip", "netns", "exec", clientNamespace, "ip", "route")
	if strings.Contains(routes, "10.80.") || strings.Contains(routes, "128.0.0.0/1") || strings.Contains(routes, "192.0.2.1 ") {
		t.Fatalf("routes survived the client:\n%s", routes)
	}
}

func setUpNamespaces(t *testing.T) {
	t.Helper()
	remove := func() {
		_ = exec.Command("ip", "netns", "delete", serverNamespace).Run()
		_ = exec.Command("ip", "netns", "delete", clientNamespace).Run()
	}
	remove()
	t.Cleanup(remove)
	run(t, "ip", "netns", "add", serverNamespace)
	run(t, "ip", "netns", "add", clientNamespace)
	run(t, "ip", "link", "add", "gsm-e2e-s", "netns", serverNamespace, "type", "veth",
		"peer", "name", "gsm-e2e-c", "netns", clientNamespace)
	for namespace, link := range map[string][2]string{
		serverNamespace: {"gsm-e2e-s", "192.0.2.1/24"},
		clientNamespace: {"gsm-e2e-c", "192.0.2.2/24"},
	} {
		run(t, "ip", "-n", namespace, "link", "set", "lo", "up")
		run(t, "ip", "-n", namespace, "addr", "add", link[1], "dev", link[0])
		run(t, "ip", "-n", namespace, "link", "set", link[0], "up")
	}
}

func newKeyPair(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key.Bytes(), key.PublicKey().Bytes()
}

func startProcess(t *testing.T, command *exec.Cmd) {
	t.Helper()
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = command.Process.Kill()
		_ = command.Wait()
	})
}

func readLines(reader io.Reader) <-chan string {
	lines := make(chan string, 64)
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(reader)
		for scanner.Scan() {
			lines <- scanner.Text()
		}
	}()
	return lines
}

func expectLine(t *testing.T, lines <-chan string, want string, timeout time.Duration) {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatalf("client exited before %q", want)
			}
			t.Log("client:", line)
			if line == want {
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for %q", want)
		}
	}
}

func waitFor(t *testing.T, what string, timeout time.Duration, ready func() bool) {
	t.Helper()
	for deadline := time.Now().Add(timeout); !ready(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	output, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, output)
	}
	return string(output)
}
