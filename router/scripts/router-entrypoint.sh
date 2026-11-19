#!/bin/sh
set -eu
for subnet in 10.10.10.0/24 10.10.20.0/24 10.10.30.0/24 10.10.40.0/24; do
  case "$subnet" in
    10.10.10.0/24) address=10.10.10.1 ;;
    10.10.20.0/24) address=10.10.20.1 ;;
    10.10.30.0/24) address=10.10.30.1 ;;
    10.10.40.0/24) address=10.10.40.1 ;;
  esac
  iface=$(ip -o -4 addr show | awk -v a="$address" '$4 ~ ("^" a "/") {print $2; exit}')
  [ -n "$iface" ] || { echo "No interface for $address" >&2; exit 1; }
  ip route replace "$subnet" dev "$iface"
done
/bin/sh /scripts/set-policy.sh "${POLICY:-segmented}"
exec tail -f /dev/null
