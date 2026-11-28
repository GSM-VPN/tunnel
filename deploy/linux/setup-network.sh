#!/usr/bin/env bash
# Enables IPv4 forwarding and source NAT for tunnel clients. Safe to run again.
#
#   TUNNEL_CORE_TUN_NAME  tunnel interface (default gsm0)
#   OUTBOUND_INTERFACE    interface toward the internet (default: default route)
#
# Pass "remove" to delete the rules.
set -euo pipefail

network="10.80.0.0/16"
tun="${TUNNEL_CORE_TUN_NAME:-gsm0}"
outbound="${OUTBOUND_INTERFACE:-$(ip -4 route show default | awk '{print $5; exit}')}"
if [[ -z "$outbound" ]]; then
  echo "no default route found; set OUTBOUND_INTERFACE" >&2
  exit 1
fi

rules=(
  "nat POSTROUTING -s $network -o $outbound -j MASQUERADE"
  "filter FORWARD -i $tun -o $outbound -s $network -j ACCEPT"
  "filter FORWARD -i $outbound -o $tun -d $network -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
  "filter FORWARD -i $tun -o $tun -j DROP"
)

for rule in "${rules[@]}"; do
  read -r table chain spec <<<"$rule"
  read -ra arguments <<<"$spec"
  if [[ "${1:-}" == "remove" ]]; then
    while iptables -t "$table" -D "$chain" "${arguments[@]}" 2>/dev/null; do :; done
  elif ! iptables -t "$table" -C "$chain" "${arguments[@]}" 2>/dev/null; then
    iptables -t "$table" -I "$chain" "${arguments[@]}"
  fi
done

if [[ "${1:-}" != "remove" ]]; then
  sysctl -q -w net.ipv4.ip_forward=1
  echo "forwarding $network from $tun through $outbound"
fi
