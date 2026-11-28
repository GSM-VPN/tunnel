package vpnserver

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/GSM-VPN/tunnel/internal/controller"
)

const (
	maxBodySize     = 8 << 10
	maxTimestampAge = 5 * time.Minute
)

// API serves the Gateway's signed peer requests.
type API struct {
	Peers         *Peers
	Core          Core
	Authenticator controller.GatewayAuthenticator
	// ServerID returns the ID the Gateway assigned, or "" before registration.
	ServerID func() string
	Logger   *slog.Logger
	// PublicKey is the Core's identity that clients pin.
	PublicKey string
}

type response struct {
	OK           bool   `json:"ok"`
	Message      string `json:"message,omitempty"`
	Removed      *int   `json:"removed,omitempty"`
	VPNPublicKey string `json:"vpnPublicKey,omitempty"`
}

type signedHeaders struct {
	timestamp string
	signature string
	serverID  string
	deviceID  string
}

// Handler returns the HTTP routes.
func (api API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", api.health)
	mux.HandleFunc("POST /peers/register", api.register)
	mux.HandleFunc("DELETE /peers/{publicKey}", api.remove)
	return mux
}

// health reveals no peer information because the port is reachable publicly.
func (api API) health(writer http.ResponseWriter, _ *http.Request) {
	running := api.Core.Status().State == controller.CoreRunning
	status := http.StatusOK
	if !running {
		status = http.StatusServiceUnavailable
	}
	writeJSON(writer, status, map[string]any{
		"ok": running, "role": "vpn", "protocol": ProtocolName,
		"registered": api.ServerID() != "",
	})
}

func (api API) register(writer http.ResponseWriter, request *http.Request) {
	headers, ok := api.readHeaders(writer, request)
	if !ok {
		return
	}
	var body PeerRequest
	if err := json.NewDecoder(http.MaxBytesReader(writer, request.Body, maxBodySize)).Decode(&body); err != nil {
		writeFailure(writer, http.StatusBadRequest, "invalid request body")
		return
	}
	parts := []string{
		headers.timestamp, headers.serverID, body.PublicKey, body.DeviceID,
		strings.Join(body.AllowedIPs, ","), body.UserID, strconv.FormatInt(body.ExpiresAt, 10),
	}
	if err := api.Authenticator.Verify(parts, headers.signature); err != nil {
		writeFailure(writer, http.StatusUnauthorized, "invalid gateway signature")
		return
	}
	if body.ServerID != headers.serverID || body.DeviceID != headers.deviceID {
		writeFailure(writer, http.StatusUnauthorized, "signed identity mismatch")
		return
	}
	if err := api.Peers.Register(request.Context(), body); err != nil {
		api.fail(writer, "peer registration failed", err)
		return
	}
	writeJSON(writer, http.StatusOK, response{OK: true, Message: "Peer registered", VPNPublicKey: api.PublicKey})
}

func (api API) remove(writer http.ResponseWriter, request *http.Request) {
	headers, ok := api.readHeaders(writer, request)
	if !ok {
		return
	}
	publicKey := request.PathValue("publicKey")
	parts := []string{headers.timestamp, headers.serverID, publicKey, headers.deviceID}
	if err := api.Authenticator.Verify(parts, headers.signature); err != nil {
		writeFailure(writer, http.StatusUnauthorized, "invalid gateway signature")
		return
	}
	removed, err := api.Peers.Remove(request.Context(), publicKey)
	if err != nil {
		api.fail(writer, "peer removal failed", err)
		return
	}
	writeJSON(writer, http.StatusOK, response{OK: true, Removed: &removed})
}

// readHeaders rejects stale requests and requests meant for another server.
func (api API) readHeaders(writer http.ResponseWriter, request *http.Request) (signedHeaders, bool) {
	headers := signedHeaders{
		timestamp: request.Header.Get("x-gateway-timestamp"),
		signature: request.Header.Get("x-gateway-signature"),
		serverID:  request.Header.Get("x-gateway-server-id"),
		deviceID:  request.Header.Get("x-gateway-device-id"),
	}
	millis, err := strconv.ParseInt(headers.timestamp, 10, 64)
	if err != nil || headers.signature == "" || headers.serverID == "" || headers.deviceID == "" ||
		time.Since(time.UnixMilli(millis)).Abs() > maxTimestampAge {
		writeFailure(writer, http.StatusUnauthorized, "unauthorized")
		return signedHeaders{}, false
	}
	switch expected := api.ServerID(); {
	case expected == "":
		writeFailure(writer, http.StatusServiceUnavailable, "server is not registered with the gateway")
		return signedHeaders{}, false
	case expected != headers.serverID:
		writeFailure(writer, http.StatusUnauthorized, "server id mismatch")
		return signedHeaders{}, false
	}
	return headers, true
}

func (api API) fail(writer http.ResponseWriter, message string, err error) {
	status := http.StatusBadGateway
	switch {
	case errors.Is(err, ErrInvalidPeer):
		status = http.StatusBadRequest
	case errors.Is(err, ErrCoreUnavailable):
		status = http.StatusServiceUnavailable
	}
	api.Logger.Warn(message, "error", err)
	writeFailure(writer, status, message+": "+err.Error())
}

func writeFailure(writer http.ResponseWriter, status int, message string) {
	writeJSON(writer, status, response{Message: message})
}

func writeJSON(writer http.ResponseWriter, status int, body any) {
	writer.Header().Set("content-type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(body)
}
