package vpnserver

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/GSM-VPN/tunnel/internal/controller"
	"github.com/gorilla/websocket"
)

// ProtocolName tells the Gateway which tunnel protocol this server speaks.
const ProtocolName = "gsm-tunnel"

const (
	minRetryDelay  = time.Second
	maxRetryDelay  = 30 * time.Second
	gatewayTimeout = 10 * time.Second
)

// Registration keeps the server known to the Gateway.
type Registration struct {
	Config Config
	Peers  *Peers
	Core   Core
	Logger *slog.Logger

	serverID atomic.Value
}

// Snapshot is the state reported to the Gateway.
type Snapshot struct {
	Name             string        `json:"name"`
	IP               string        `json:"ip"`
	InternalUDPPort  int           `json:"internalUdpPort"`
	ExternalUDPPort  int           `json:"externalUdpPort"`
	HTTPPort         int           `json:"httpPort"`
	ExternalHTTPPort int           `json:"externalHttpPort"`
	ManagementURL    string        `json:"managementUrl"`
	Endpoint         string        `json:"endpoint"`
	Online           bool          `json:"online"`
	LoadPercent      int           `json:"loadPercent"`
	PublicKey        string        `json:"publicKey"`
	Protocol         string        `json:"protocol"`
	Peers            []PeerSummary `json:"peers"`
}

// ServerID returns the ID assigned by the most recent registration.
func (registration *Registration) ServerID() string {
	id, _ := registration.serverID.Load().(string)
	return id
}

// Run registers, reports state, and registers again whenever the connection is
// lost, because a restarted Gateway no longer knows the previous session key.
func (registration *Registration) Run(ctx context.Context) {
	delay := minRetryDelay
	for ctx.Err() == nil {
		connected, err := registration.session(ctx)
		if ctx.Err() != nil {
			return
		}
		if connected {
			delay = minRetryDelay
		}
		registration.Logger.Warn("gateway connection lost", "error", err, "retry_in", delay)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(delay*2, maxRetryDelay)
	}
}

func (registration *Registration) session(ctx context.Context) (bool, error) {
	key, err := registration.register(ctx)
	if err != nil {
		return false, err
	}
	target, err := url.Parse(registration.Config.GatewayURL + "/vpn/info")
	if err != nil {
		return false, err
	}
	target.Scheme = strings.Replace(target.Scheme, "http", "ws", 1)
	target.RawQuery = url.Values{"wsKey": {key}}.Encode()

	dialer := websocket.Dialer{HandshakeTimeout: gatewayTimeout, Proxy: http.ProxyFromEnvironment}
	connection, _, err := dialer.DialContext(ctx, target.String(), nil)
	if err != nil {
		// The URL holds the session key, so it is not included.
		return false, fmt.Errorf("connect gateway websocket: %w", err)
	}
	defer connection.Close()
	registration.Logger.Info("registered with gateway", "server_id", registration.ServerID())

	// The Gateway answers every report, so silence means the link is dead.
	patience := 3*registration.Config.Heartbeat + gatewayTimeout
	closed := make(chan error, 1)
	go func() {
		for {
			_ = connection.SetReadDeadline(time.Now().Add(patience))
			if _, _, err := connection.ReadMessage(); err != nil {
				closed <- err
				return
			}
		}
	}()

	ticker := time.NewTicker(registration.Config.Heartbeat)
	defer ticker.Stop()
	for {
		_ = connection.SetWriteDeadline(time.Now().Add(gatewayTimeout))
		if err := connection.WriteJSON(registration.snapshot()); err != nil {
			return true, fmt.Errorf("report state: %w", err)
		}
		select {
		case <-ctx.Done():
			return true, ctx.Err()
		case err := <-closed:
			return true, err
		case <-ticker.C:
		case <-registration.Peers.Changed():
		}
	}
}

func (registration *Registration) register(ctx context.Context) (string, error) {
	config := registration.Config
	body := map[string]any{
		"ip":               config.ServerIP,
		"internalUdpPort":  config.InternalUDPPort,
		"externalUdpPort":  config.ExternalUDPPort,
		"httpPort":         config.HTTPPort,
		"externalHttpPort": config.ExternalHTTPPort,
		"name":             config.ServerName,
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	timestamp := strconv.FormatInt(time.Now().UnixMilli(), 10)
	signature := sign(config.sharedSecret, []string{
		timestamp, config.ServerIP,
		strconv.Itoa(config.InternalUDPPort), strconv.Itoa(config.ExternalUDPPort),
		strconv.Itoa(config.HTTPPort), strconv.Itoa(config.ExternalHTTPPort),
		config.ServerName,
	})

	ctx, cancel := context.WithTimeout(ctx, gatewayTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, config.GatewayURL+"/vpn/register", bytes.NewReader(encoded))
	if err != nil {
		return "", err
	}
	request.Header.Set("content-type", "application/json")
	request.Header.Set("x-gateway-timestamp", timestamp)
	request.Header.Set("x-gateway-signature", signature)
	reply, err := http.DefaultClient.Do(request)
	if err != nil {
		return "", fmt.Errorf("register with gateway: %w", err)
	}
	defer reply.Body.Close()
	var result struct {
		OK      bool   `json:"ok"`
		Message string `json:"message"`
		WSKey   string `json:"wsKey"`
		Server  struct {
			ID string `json:"id"`
		} `json:"server"`
	}
	if err := json.NewDecoder(io.LimitReader(reply.Body, 1<<20)).Decode(&result); err != nil {
		return "", fmt.Errorf("register with gateway: status %d: %w", reply.StatusCode, err)
	}
	if !result.OK || result.WSKey == "" || result.Server.ID == "" {
		return "", fmt.Errorf("gateway refused registration: status %d: %s", reply.StatusCode, result.Message)
	}
	registration.serverID.Store(result.Server.ID)
	return result.WSKey, nil
}

func (registration *Registration) snapshot() Snapshot {
	config := registration.Config
	peers := registration.Peers.List()
	return Snapshot{
		Name:             config.ServerName,
		IP:               config.ServerIP,
		InternalUDPPort:  config.InternalUDPPort,
		ExternalUDPPort:  config.ExternalUDPPort,
		HTTPPort:         config.HTTPPort,
		ExternalHTTPPort: config.ExternalHTTPPort,
		ManagementURL:    "http://" + net.JoinHostPort(config.ServerIP, strconv.Itoa(config.ExternalHTTPPort)),
		Endpoint:         net.JoinHostPort(config.ServerIP, strconv.Itoa(config.ExternalUDPPort)),
		Online:           registration.Core.Status().State == controller.CoreRunning,
		LoadPercent:      min(100, len(peers)*100/max(config.MaxPeers, 1)),
		PublicKey:        config.PublicKey,
		Protocol:         ProtocolName,
		Peers:            peers,
	}
}

func sign(secret string, parts []string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(strings.Join(parts, "|")))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
