FROM debian:trixie-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends suricata suricata-update ca-certificates python3-yaml iproute2 && rm -rf /var/lib/apt/lists/*
RUN suricata-update
COPY suricata/configure.py /opt/configure.py
RUN mkdir -p /out && python3 /opt/configure.py && suricata -T -c /etc/suricata/resilix.yaml
COPY interface.sh /opt/interface.sh
COPY suricata/run.sh /opt/run.sh
RUN sed -i 's/\r$//' /opt/*.sh
ENTRYPOINT ["/bin/sh","/opt/run.sh"]
