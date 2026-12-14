#!/bin/sh
set -eu
. /opt/interface.sh
echo "Suricata passive interface $iface"
exec suricata -c /etc/suricata/resilix.yaml --pcap="$iface" --runmode single -l /out
