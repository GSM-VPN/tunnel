package vpnserver

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GSM-VPN/tunnel/internal/controller"
	"github.com/GSM-VPN/tunnel/internal/protocol"
	"github.com/gorilla/websocket"
)

const secret = "test-secret"

type fakeCore struct {
	mu        sync.Mutex
	peers     map[uint64]protocol.PeerRegistration
	state     controller.CoreState
	applyErr  error
	revokeErr error
	listErr   error
	lists     []protocol.BlockList
}

func (core *fakeCore) ApplyBlockList(_ context.Context, list protocol.BlockList, _ uint64) error {
	core.mu.Lock()
	defer core.mu.Unlock()
	if core.listErr != nil {
		return core.listErr
	}
	core.lists = append(core.lists, list)
	return nil
}

func newFakeCore() *fakeCore {
	return &fakeCore{peers: map[uint64]protocol.PeerRegistration{}, state: controller.CoreRunning}
}

func (core *fakeCore) ApplyPeerApproval(_ context.Context, peer protocol.PeerRegistration, _ uint64) error {
	core.mu.Lock()
	defer core.mu.Unlock()
	if core.applyErr != nil {
		return core.applyErr
	}
	core.peers[peer.PeerID] = peer
	return nil
}

func (core *fakeCore) RevokePeerApproval(_ context.Context, peerID, _ uint64) error {
	core.mu.Lock()
	defer core.mu.Unlock()
	if core.revokeErr != nil {
		return core.revokeErr
	}
	delete(core.peers, peerID)
	return nil
}

func (core *fakeCore) Status() controller.CoreStatus {
	return controller.CoreStatus{State: core.state}
}

func key(fill byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, 32))
}

func peerRequest(device string, fill byte, address string) PeerRequest {
	return PeerRequest{
		PublicKey: key(fill), AllowedIPs: []string{address}, ServerID: "server-1",
		DeviceID: device, UserID: "user", ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}
}

func newAPI(t *testing.T, core Core) (API, *Peers) {
	t.Helper()
	authenticator, err := controller.NewGatewayAuthenticator(secret)
	if err != nil {
		t.Fatal(err)
	}
	peers := NewPeers(core)
	return API{
		Peers: peers, Core: core, Authenticator: authenticator,
		ServerID:  func() string { return "server-1" },
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		PublicKey: key(9),
	}, peers
}

func call(t *testing.T, handler http.Handler, method, path string, body any, parts func(timestamp string) []string, device string) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(encoded)
	}
	timestamp := strconv.FormatInt(time.Now().UnixMilli(), 10)
	request := httptest.NewRequest(method, path, reader)
	request.Header.Set("x-gateway-timestamp", timestamp)
	request.Header.Set("x-gateway-signature", sign(secret, parts(timestamp)))
	request.Header.Set("x-gateway-server-id", "server-1")
	request.Header.Set("x-gateway-device-id", device)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

func registerParts(request PeerRequest) func(string) []string {
	return func(timestamp string) []string {
		return []string{
			timestamp, "server-1", request.PublicKey, request.DeviceID,
			strings.Join(request.AllowedIPs, ","), request.UserID,
			strconv.FormatInt(request.ExpiresAt, 10),
		}
	}
}

func TestRegisterAndRemoveThroughSignedRequests(t *testing.T) {
	core := newFakeCore()
	api, peers := newAPI(t, core)
	// A key whose Base64 form contains "/" must survive the URL path.
	request := peerRequest("device-a", 0xff, "10.80.0.2/32")

	recorder := call(t, api.Handler(), http.MethodPost, "/peers/register", request, registerParts(request), "device-a")
	if recorder.Code != http.StatusOK || len(core.peers) != 1 {
		t.Fatalf("register: %d %s", recorder.Code, recorder.Body)
	}
	recorder = call(t, api.Handler(), http.MethodDelete, "/peers/"+url.PathEscape(request.PublicKey), nil,
		func(timestamp string) []string {
			return []string{timestamp, "server-1", request.PublicKey, "device-a"}
		}, "device-a")
	if recorder.Code != http.StatusOK || len(core.peers) != 0 || len(peers.List()) != 0 {
		t.Fatalf("remove: %d %s", recorder.Code, recorder.Body)
	}
}

func TestSignatureCoversAddressAndExpiry(t *testing.T) {
	api, _ := newAPI(t, newFakeCore())
	signed := peerRequest("device-a", 1, "10.80.0.2/32")
	tampered := signed
	tampered.AllowedIPs = []string{"10.80.0.3/32"}
	recorder := call(t, api.Handler(), http.MethodPost, "/peers/register", tampered, registerParts(signed), "device-a")
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("tampered address accepted: %d", recorder.Code)
	}
}

func TestInvalidRegistrationsAreRejected(t *testing.T) {
	api, _ := newAPI(t, newFakeCore())
	expired := peerRequest("device-a", 1, "10.80.0.2/32")
	expired.ExpiresAt = time.Now().Add(-time.Minute).Unix()
	for name, request := range map[string]PeerRequest{
		"expired":         expired,
		"outside network": peerRequest("device-a", 1, "10.10.0.2/32"),
		"server address":  peerRequest("device-a", 1, "10.80.0.1/32"),
		"subnet":          peerRequest("device-a", 1, "10.80.0.0/16"),
	} {
		recorder := call(t, api.Handler(), http.MethodPost, "/peers/register", request, registerParts(request), "device-a")
		if recorder.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d %s", name, recorder.Code, recorder.Body)
		}
	}
}

func TestReconnectReplacesThePreviousApproval(t *testing.T) {
	core := newFakeCore()
	peers := NewPeers(core)
	ctx := context.Background()
	for _, request := range []PeerRequest{
		peerRequest("device-a", 1, "10.80.0.2/32"),
		peerRequest("device-a", 2, "10.80.0.2/32"),
		// Another device that was handed the same address displaces it.
		peerRequest("device-b", 3, "10.80.0.2/32"),
	} {
		if err := peers.Register(ctx, request); err != nil {
			t.Fatal(err)
		}
	}
	list := peers.List()
	if len(list) != 1 || list[0].DeviceID != "device-b" || len(core.peers) != 1 {
		t.Fatalf("unexpected approvals: %+v", list)
	}
}

func TestFailuresAreReportedAndNotRemembered(t *testing.T) {
	core := newFakeCore()
	peers := NewPeers(core)
	ctx := context.Background()
	request := peerRequest("device-a", 1, "10.80.0.2/32")

	core.state = controller.CoreStarting
	if err := peers.Register(ctx, request); !errors.Is(err, ErrCoreUnavailable) {
		t.Fatalf("want unavailable, got %v", err)
	}
	core.state = controller.CoreRunning
	core.applyErr = errors.New("rejected")
	if err := peers.Register(ctx, request); err == nil || len(peers.List()) != 0 {
		t.Fatal("a rejected approval was reported as registered")
	}
	core.applyErr = nil
	if err := peers.Register(ctx, request); err != nil {
		t.Fatal(err)
	}
	core.revokeErr = errors.New("ipc down")
	if _, err := peers.Remove(ctx, request.PublicKey); err == nil || len(peers.List()) != 1 {
		t.Fatal("a failed removal was reported as success")
	}
	// The Core may already have dropped the approval by itself.
	core.revokeErr = controller.ErrCoreRejectedRequest
	if removed, err := peers.Remove(ctx, request.PublicKey); err != nil || removed != 1 {
		t.Fatalf("removal after Core expiry: %d %v", removed, err)
	}
}

func TestExpiredApprovalsAreRemoved(t *testing.T) {
	core := newFakeCore()
	peers := NewPeers(core)
	if err := peers.Register(context.Background(), peerRequest("device-a", 1, "10.80.0.2/32")); err != nil {
		t.Fatal(err)
	}
	peers.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if err := peers.RemoveExpired(context.Background()); err != nil || len(core.peers) != 0 {
		t.Fatalf("expired approval survived: %v", err)
	}
}

// A restarted Gateway forgets session keys, so the server must register again.
func TestRegistersAgainAfterTheGatewayDropsTheConnection(t *testing.T) {
	var mu sync.Mutex
	registrations := 0
	reports := make(chan Snapshot, 8)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /vpn/register", func(writer http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		registrations++
		key := "key-" + strconv.Itoa(registrations)
		mu.Unlock()
		writeJSON(writer, http.StatusOK, map[string]any{"ok": true, "wsKey": key, "server": map[string]string{"id": "server-1"}})
	})
	mux.HandleFunc("GET /vpn/info", func(writer http.ResponseWriter, request *http.Request) {
		connection, err := (&websocket.Upgrader{}).Upgrade(writer, request, nil)
		if err != nil {
			return
		}
		defer connection.Close()
		var snapshot Snapshot
		if connection.ReadJSON(&snapshot) == nil {
			// The same policy on both connections.
			_ = connection.WriteJSON(map[string]any{"ok": true, "policy": map[string]any{
				"domains": []string{"Blocked.test."}, "ips": []string{},
			}})
			reports <- snapshot
		}
		// Returning closes the connection, like a Gateway restart.
	})
	gateway := httptest.NewServer(mux)
	defer gateway.Close()

	core := newFakeCore()
	registration := &Registration{
		Config: Config{GatewayURL: gateway.URL, Heartbeat: time.Second, MaxPeers: 4, PublicKey: key(9), sharedSecret: secret},
		Peers:  NewPeers(core), Core: core,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go registration.Run(ctx)

	for range 2 {
		select {
		case snapshot := <-reports:
			if !snapshot.Online || snapshot.Protocol != ProtocolName || snapshot.PublicKey != key(9) {
				t.Fatalf("unexpected report: %+v", snapshot)
			}
		case <-ctx.Done():
			t.Fatal("the server did not register again")
		}
	}
	if registration.ServerID() != "server-1" {
		t.Fatal("server ID was not stored")
	}
	cancel()
	core.mu.Lock()
	defer core.mu.Unlock()
	if len(core.lists) != 1 || !slices.Equal(core.lists[0].Domains, []string{"blocked.test"}) {
		t.Fatalf("an unchanged block list must be applied once: %+v", core.lists)
	}
}

func TestPolicyIsRetriedUntilTheCoreAcceptsIt(t *testing.T) {
	core := newFakeCore()
	registration := &Registration{Core: core, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	message := []byte(`{"policy":{"domains":[],"ips":["203.0.113.9","198.51.100.77/24","2001:db8::1","bad"]}}`)

	core.listErr = errors.New("core is restarting")
	registration.applyPolicy(context.Background(), message)
	core.listErr = nil
	registration.applyPolicy(context.Background(), message)
	registration.applyPolicy(context.Background(), message)
	// A Gateway without a policy changes nothing.
	registration.applyPolicy(context.Background(), []byte(`{"ok":true}`))

	if len(core.lists) != 1 {
		t.Fatalf("applied %d times", len(core.lists))
	}
	want := []netip.Prefix{netip.MustParsePrefix("203.0.113.9/32"), netip.MustParsePrefix("198.51.100.0/24")}
	if !slices.Equal(core.lists[0].Networks, want) {
		t.Fatalf("networks: %v", core.lists[0].Networks)
	}

	// Removing every entry is a change too.
	registration.applyPolicy(context.Background(), []byte(`{"policy":{"domains":[],"ips":[]}}`))
	if len(core.lists) != 2 || len(core.lists[1].Networks) != 0 {
		t.Fatalf("empty policy was not applied: %+v", core.lists)
	}
}

func TestConfigDerivesThePublicKeyAndRequiresAddresses(t *testing.T) {
	values := map[string]string{
		"GATEWAY_SHARED_SECRET": secret, "TUNNEL_CORE_BINARY": "core", "TUNNEL_CORE_IPC_SOCKET": "core.sock",
		"SERVER_PRIVATE_KEY": key(1), "SERVER_IP": "192.0.2.1", "GATEWAY_URL": "http://gateway/",
	}
	lookup := func(name string) (string, bool) { value, ok := values[name]; return value, ok }
	config, err := ParseConfig(lookup)
	if err != nil {
		t.Fatal(err)
	}
	if config.PublicKey == "" || config.PublicKey == key(1) || config.GatewayURL != "http://gateway" {
		t.Fatalf("unexpected config: %+v", config.GatewayURL)
	}
	delete(values, "SERVER_IP")
	if _, err := ParseConfig(lookup); err == nil {
		t.Fatal("SERVER_IP must be required")
	}
}
