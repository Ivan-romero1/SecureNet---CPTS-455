#!/bin/sh
set -eu
mode=${1:-segmented}
case "$mode" in
  baseline|segmented|block-quic) ;;
  *) echo "Usage: set-policy.sh baseline|segmented|block-quic" >&2; exit 2 ;;
esac
iptables -P FORWARD DROP
iptables -F FORWARD
conntrack -F
# Bind source subnets to their actual ingress interfaces before accepting state.
# Do not rely on ethN ordering: Docker can attach networks in any order.
interface_for() {
  ip -o -4 addr show | awk -v address="$1/24" '$4 == address {print $2; exit}'
}
for segment in 10 20 30 40; do
  iface=$(interface_for "10.10.$segment.1")
  [ -n "$iface" ] || { echo "Missing interface for segment $segment" >&2; exit 1; }
  iptables -A FORWARD -i "$iface" ! -s "10.10.$segment.0/24" -j DROP
done
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
# Guests are intentionally denied every routed path, including access to the router itself.
guest_iface=$(interface_for 10.10.40.1)
if [ -n "$guest_iface" ]; then
  iptables -C INPUT -i "$guest_iface" -j DROP 2>/dev/null || iptables -I INPUT 1 -i "$guest_iface" -j DROP
fi
case "$mode" in
  baseline)
    # Routed baseline: IT and management may reach server services; other forwarding is denied.
    for source in 10.10.10.0/24 10.10.30.0/24; do
      iface=$(interface_for "${source%0/24}1")
      iptables -A FORWARD -i "$iface" -s "$source" -d 10.10.20.0/24 -j ACCEPT
    done
    ;;
  segmented|block-quic)
    for source in 10.10.10.0/24 10.10.30.0/24; do
      iface=$(interface_for "${source%0/24}1")
      iptables -A FORWARD -i "$iface" -s "$source" -d 10.10.20.10 -p tcp --dport 443 -j ACCEPT
      if [ "$mode" = segmented ]; then
        iptables -A FORWARD -i "$iface" -s "$source" -d 10.10.20.10 -p udp --dport 443 -j ACCEPT
      fi
      iptables -A FORWARD -i "$iface" -s "$source" -d 10.10.20.11 -p tcp --dport 5201 -j ACCEPT
      iptables -A FORWARD -i "$iface" -s "$source" -d 10.10.20.11 -p udp --dport 5201 -j ACCEPT
    done
    ;;
esac
iptables -A FORWARD -s 10.10.40.0/24 -j DROP
echo "Applied policy: $mode (FORWARD default DROP; conntrack flushed)"
