#!/bin/sh
set -eu
# Only the explicitly identified bank frontend; never use host or any.
iface=$(ip -o -4 addr show | awk -v ip="$BANK_FRONT_IP" '{split($4,a,"/"); if(a[1]==ip) {split($2,b,"@"); print b[1]}}')
case "$iface" in eth[0-9]*) ;; *) echo 'BANK frontend interface not found' >&2; exit 2;; esac
[ "$(printf '%s\n' "$iface" | wc -l)" -eq 1 ] || exit 2
export iface
