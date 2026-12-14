#!/bin/sh
set -eu
/var/ossec/bin/wazuh-analysisd -t
/var/ossec/bin/wazuh-logcollector -t
/var/ossec/bin/wazuh-control start
trap '/var/ossec/bin/wazuh-control stop; exit 0' TERM INT
while :; do
  status=$(/var/ossec/bin/wazuh-control status || true)
  printf "%s\n" "$status" | grep -q "wazuh-analysisd is running" || exit 2
  printf "%s\n" "$status" | grep -q "wazuh-logcollector is running" || exit 2
  sleep 5 & wait $!
done
