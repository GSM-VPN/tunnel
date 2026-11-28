package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// ErrBlockListInvalid reports a block list that cannot be sent to the Core.
var ErrBlockListInvalid = errors.New("invalid block list")

// BlockList holds the destinations that tunnel clients must not reach.
type BlockList struct {
	// Domains also cover their subdomains.
	Domains []string
	// Networks are IPv4 only; the Core refuses all IPv6 traffic.
	Networks []netip.Prefix
}

// MarshalBinary encodes a count of domains, each a length and the name,
// followed by a count of networks, each an address and a prefix length.
func (list BlockList) MarshalBinary() ([]byte, error) {
	payload := binary.BigEndian.AppendUint32(nil, uint32(len(list.Domains)))
	for _, domain := range list.Domains {
		if domain == "" || len(domain) > 253 {
			return nil, fmt.Errorf("%w: domain length %d", ErrBlockListInvalid, len(domain))
		}
		payload = binary.BigEndian.AppendUint16(payload, uint16(len(domain)))
		payload = append(payload, domain...)
	}
	payload = binary.BigEndian.AppendUint32(payload, uint32(len(list.Networks)))
	for _, network := range list.Networks {
		if !network.IsValid() || !network.Addr().Is4() {
			return nil, fmt.Errorf("%w: network %s", ErrBlockListInvalid, network)
		}
		address := network.Addr().As4()
		payload = append(payload, address[:]...)
		payload = append(payload, byte(network.Bits()))
	}
	if len(payload) > MaxManagementFrameSize-managementRequestSize-managementFrameHeaderSize {
		return nil, fmt.Errorf("%w: too large", ErrBlockListInvalid)
	}
	return payload, nil
}
