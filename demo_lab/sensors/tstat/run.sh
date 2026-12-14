#!/bin/sh
set -eu
. /opt/interface.sh

printf '%s/32\n' "$BANK_FRONT_IP" > /tmp/bank.internal

out="/out/run-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir "$out"

echo "Tstat interface=$iface internal=$BANK_FRONT_IP"

exec tstat -l -i "$iface" \
    -N /tmp/bank.internal \
    -T /etc/resilix-tstat.conf \
    -s "$out" -0
