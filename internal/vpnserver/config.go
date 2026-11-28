// Package vpnserver connects the Tunnel Core to the GSM VPN Gateway. It
// registers the server, accepts signed peer approvals, and keeps the Core in
// step with them.
package vpnserver

import (
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/GSM-VPN/tunnel/internal/controller"
)

// Config holds the deployment settings of one VPN server.
type Config struct {
	HTTPPort         int
	ExternalHTTPPort int
	InternalUDPPort  int
	ExternalUDPPort  int
	ServerIP         string
	ServerName       string
	GatewayURL       string
	Heartbeat        time.Duration
	// PublicKey is derived from SERVER_PRIVATE_KEY, which the Core reads from
	// the inherited environment.
	PublicKey     string
	MaxPeers      int
	Authenticator controller.GatewayAuthenticator
	Core          controller.CoreCommand

	sharedSecret string
}

// LoadConfig reads the settings from the environment.
func LoadConfig() (Config, error) {
	return ParseConfig(os.LookupEnv)
}

// ParseConfig reads the settings through lookup so that tests need not change
// the process environment.
func ParseConfig(lookup func(string) (string, bool)) (Config, error) {
	service, err := controller.ParseVPNServerConfig(lookup)
	if err != nil {
		return Config{}, err
	}
	authenticator, err := service.Authenticator()
	if err != nil {
		return Config{}, err
	}
	text := func(name, fallback string) string {
		if value, ok := lookup(name); ok && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
		return fallback
	}
	var failures []error
	port := func(name string, fallback int) int {
		value, err := strconv.Atoi(text(name, strconv.Itoa(fallback)))
		if err != nil || value < 1 || value > 65535 {
			failures = append(failures, fmt.Errorf("%s must be a port number", name))
		}
		return value
	}
	required := func(name string) string {
		value := text(name, "")
		if value == "" {
			failures = append(failures, fmt.Errorf("%s is required", name))
		}
		return value
	}

	httpPort := port("HTTP_PORT", 8081)
	udpPort := port("INTERNAL_UDP_PORT", 51820)
	heartbeat, err := strconv.Atoi(text("HEARTBEAT_INTERVAL_MS", "15000"))
	if err != nil || heartbeat < 100 {
		failures = append(failures, errors.New("HEARTBEAT_INTERVAL_MS must be at least 100"))
	}
	publicKey, err := publicKeyFromEnvironment(required("SERVER_PRIVATE_KEY"))
	if err != nil {
		failures = append(failures, err)
	}
	secret, _ := lookup(controller.GatewaySharedSecretEnv)
	config := Config{
		HTTPPort:         httpPort,
		ExternalHTTPPort: port("EXTERNAL_HTTP_PORT", httpPort),
		InternalUDPPort:  udpPort,
		ExternalUDPPort:  port("EXTERNAL_UDP_PORT", udpPort),
		ServerIP:         required("SERVER_IP"),
		ServerName:       text("SERVER_NAME", "GSM-VPN Server"),
		GatewayURL:       strings.TrimRight(required("GATEWAY_URL"), "/"),
		Heartbeat:        time.Duration(heartbeat) * time.Millisecond,
		PublicKey:        publicKey,
		MaxPeers:         int(service.Core.MaxPeers),
		Authenticator:    authenticator,
		Core:             service.Core,
		sharedSecret:     secret,
	}
	if err := errors.Join(failures...); err != nil {
		return Config{}, err
	}
	return config, nil
}

func publicKeyFromEnvironment(encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return "", errors.New("SERVER_PRIVATE_KEY must be standard Base64")
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", errors.New("SERVER_PRIVATE_KEY must decode to 32 bytes")
	}
	return base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}
