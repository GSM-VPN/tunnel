package vpnserver

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/GSM-VPN/tunnel/internal/controller"
	"github.com/GSM-VPN/tunnel/internal/protocol"
)

var (
	// ErrInvalidPeer reports a registration that can never succeed.
	ErrInvalidPeer = errors.New("invalid peer registration")
	// ErrCoreUnavailable reports that the Core cannot apply changes now.
	ErrCoreUnavailable = errors.New("tunnel core is not running")
)

// Core is the part of the Core controller that manages approvals and the
// block list.
type Core interface {
	ApplyBlockList(ctx context.Context, list protocol.BlockList, requestID uint64) error
	ApplyPeerApproval(ctx context.Context, peer protocol.PeerRegistration, requestID uint64) error
	RevokePeerApproval(ctx context.Context, peerID, requestID uint64) error
	Status() controller.CoreStatus
}

// PeerRequest is the Gateway's registration body.
type PeerRequest struct {
	PublicKey  string   `json:"publicKey"`
	AllowedIPs []string `json:"allowedIps"`
	ServerID   string   `json:"serverId"`
	DeviceID   string   `json:"deviceId"`
	UserID     string   `json:"userId"`
	// ExpiresAt is in Unix seconds.
	ExpiresAt int64 `json:"expiresAt"`
}

// PeerSummary is reported to the Gateway so it can reconcile its leases.
type PeerSummary struct {
	PublicKey  string   `json:"publicKey"`
	DeviceID   string   `json:"deviceId"`
	AllowedIPs []string `json:"allowedIps"`
}

type peerRecord struct {
	summary   PeerSummary
	peerID    uint64
	address   netip.Addr
	expiresAt time.Time
}

// Peers serializes every approval change and remembers what the Core holds.
type Peers struct {
	mu        sync.Mutex
	core      Core
	records   map[string]peerRecord
	requestID uint64
	now       func() time.Time
	changed   chan struct{}
}

// NewPeers creates an empty approval set.
func NewPeers(core Core) *Peers {
	return &Peers{
		core:    core,
		records: make(map[string]peerRecord),
		// Separate from the request IDs used during Core synchronization.
		requestID: 1 << 32,
		now:       time.Now,
		changed:   make(chan struct{}, 1),
	}
}

// Changed signals that the peer list differs from the last report.
func (peers *Peers) Changed() <-chan struct{} {
	return peers.changed
}

// Register replaces any approval that shares the device, key, or address.
func (peers *Peers) Register(ctx context.Context, request PeerRequest) error {
	record, registration, err := peers.parse(request)
	if err != nil {
		return err
	}
	peers.mu.Lock()
	defer peers.mu.Unlock()
	if peers.core.Status().State != controller.CoreRunning {
		return ErrCoreUnavailable
	}
	for key, existing := range peers.records {
		if key == request.PublicKey || existing.peerID == record.peerID || existing.address == record.address {
			if err := peers.revokeLocked(ctx, key); err != nil {
				return err
			}
		}
	}
	peers.requestID++
	if err := peers.core.ApplyPeerApproval(ctx, registration, peers.requestID); err != nil {
		// Do not let a rejected approval return after a Core restart.
		peers.requestID++
		_ = peers.core.RevokePeerApproval(ctx, record.peerID, peers.requestID)
		return fmt.Errorf("apply approval: %w", err)
	}
	peers.records[request.PublicKey] = record
	peers.notify()
	return nil
}

// Remove revokes the approval for a public key. Removing an unknown key
// succeeds and reports zero.
func (peers *Peers) Remove(ctx context.Context, publicKey string) (int, error) {
	peers.mu.Lock()
	defer peers.mu.Unlock()
	if _, ok := peers.records[publicKey]; !ok {
		return 0, nil
	}
	if err := peers.revokeLocked(ctx, publicKey); err != nil {
		return 0, err
	}
	return 1, nil
}

// RemoveExpired revokes every approval past its expiry.
func (peers *Peers) RemoveExpired(ctx context.Context) error {
	peers.mu.Lock()
	defer peers.mu.Unlock()
	now := peers.now()
	var failures []error
	for key, record := range peers.records {
		if !record.expiresAt.After(now) {
			failures = append(failures, peers.revokeLocked(ctx, key))
		}
	}
	return errors.Join(failures...)
}

// List returns the approvals in a stable order.
func (peers *Peers) List() []PeerSummary {
	peers.mu.Lock()
	defer peers.mu.Unlock()
	list := make([]PeerSummary, 0, len(peers.records))
	for _, record := range peers.records {
		list = append(list, record.summary)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].PublicKey < list[j].PublicKey })
	return list
}

func (peers *Peers) revokeLocked(ctx context.Context, publicKey string) error {
	record := peers.records[publicKey]
	peers.requestID++
	err := peers.core.RevokePeerApproval(ctx, record.peerID, peers.requestID)
	// A rejection means the Core no longer holds the approval, for example
	// because it expired there first.
	if err != nil && !errors.Is(err, controller.ErrCoreRejectedRequest) {
		return fmt.Errorf("revoke approval: %w", err)
	}
	delete(peers.records, publicKey)
	peers.notify()
	return nil
}

func (peers *Peers) notify() {
	select {
	case peers.changed <- struct{}{}:
	default:
	}
}

func (peers *Peers) parse(request PeerRequest) (peerRecord, protocol.PeerRegistration, error) {
	fail := func(reason string) (peerRecord, protocol.PeerRegistration, error) {
		return peerRecord{}, protocol.PeerRegistration{}, fmt.Errorf("%w: %s", ErrInvalidPeer, reason)
	}
	rawKey, err := base64.StdEncoding.Strict().DecodeString(request.PublicKey)
	if err != nil || len(rawKey) != 32 {
		return fail("publicKey must be 32 bytes of Base64")
	}
	if len(request.AllowedIPs) != 1 {
		return fail("exactly one tunnel address is required")
	}
	prefix, err := netip.ParsePrefix(request.AllowedIPs[0])
	if err != nil || !prefix.Addr().Is4() || prefix.Bits() != 32 {
		return fail("allowedIps must hold one IPv4 /32 address")
	}
	approval := controller.PeerApproval{
		PeerID:    PeerID(request.DeviceID),
		UserID:    request.UserID,
		IPv4:      prefix.Addr().As4(),
		HasIPv4:   true,
		ExpiresAt: time.Unix(request.ExpiresAt, 0),
		ServerID:  request.ServerID,
		DeviceID:  request.DeviceID,
	}
	copy(approval.PublicKey[:], rawKey)
	registration, err := approval.ProtocolPeer(peers.now(), request.ServerID)
	if err != nil {
		return fail(err.Error())
	}
	return peerRecord{
		summary: PeerSummary{
			PublicKey:  request.PublicKey,
			DeviceID:   request.DeviceID,
			AllowedIPs: request.AllowedIPs,
		},
		peerID:    approval.PeerID,
		address:   prefix.Addr(),
		expiresAt: approval.ExpiresAt,
	}, registration, nil
}

// PeerID derives the stable Core identifier of a device.
func PeerID(deviceID string) uint64 {
	digest := sha256.Sum256([]byte(deviceID))
	return max(binary.BigEndian.Uint64(digest[:8]), 1)
}
