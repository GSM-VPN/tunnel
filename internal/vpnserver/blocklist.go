package vpnserver

import (
	"net/netip"
	"strings"

	"github.com/GSM-VPN/tunnel/internal/protocol"
)

// Policy is the block list as the Gateway sends it.
type Policy struct {
	Domains []string `json:"domains"`
	// IPs are single addresses or CIDR ranges.
	IPs []string `json:"ips"`
}

// BlockList converts the policy and reports the entries it had to leave out.
// IPv6 entries are not needed, because no IPv6 traffic leaves the server.
func (policy Policy) BlockList() (protocol.BlockList, []string) {
	var list protocol.BlockList
	var invalid []string
	for _, entry := range policy.Domains {
		domain := strings.ToLower(strings.Trim(strings.TrimSpace(entry), "."))
		if domain == "" || len(domain) > 253 {
			invalid = append(invalid, entry)
			continue
		}
		list.Domains = append(list.Domains, domain)
	}
	for _, entry := range policy.IPs {
		prefix, err := netip.ParsePrefix(entry)
		if err != nil {
			address, addressErr := netip.ParseAddr(entry)
			if addressErr != nil {
				invalid = append(invalid, entry)
				continue
			}
			prefix = netip.PrefixFrom(address, address.BitLen())
		}
		if prefix.Addr().Is4() {
			list.Networks = append(list.Networks, prefix.Masked())
		}
	}
	return list, invalid
}
