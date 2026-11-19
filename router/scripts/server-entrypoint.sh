#!/bin/sh
set -eu
router=10.10.20.1
for subnet in 10.10.10.0/24 10.10.30.0/24 10.10.40.0/24; do
  ip route replace "$subnet" via "$router"
done
exec "$@"
