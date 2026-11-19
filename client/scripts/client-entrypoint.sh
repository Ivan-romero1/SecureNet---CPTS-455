#!/bin/sh
set -eu
gateway=$1
ip route replace default via "$gateway"
exec tail -f /dev/null
