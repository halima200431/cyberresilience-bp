#!/bin/sh
set -eu
case "$AMINER_LEARN" in true|false) ;; *) exit 2;; esac
sed "s/^LearnMode:.*/LearnMode: $AMINER_LEARN/" /opt/resilix-aminer.yml >/etc/aminer/config.yml
chown aminer:aminer /var/lib/aminer
chmod 700 /var/lib/aminer
echo "AMiner LearnMode=$AMINER_LEARN; experimental bank baseline"
exec aminer --config /etc/aminer/config.yml
