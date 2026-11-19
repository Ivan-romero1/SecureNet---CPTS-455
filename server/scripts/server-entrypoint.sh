#!/bin/sh
set -eu
ip route replace default via 10.10.20.1
exec "$@"
