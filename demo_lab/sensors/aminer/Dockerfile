FROM debian:trixie-slim

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends logdata-anomaly-miner=2.6.1-2 python3-yaml && rm -rf /var/lib/apt/lists/*

RUN /usr/bin/python3 -c "import yaml; print(yaml.__version__)"

COPY aminer/config.yml /opt/resilix-aminer.yml
COPY aminer/run.sh /opt/run.sh

RUN sed -i 's/\r$//' /opt/run.sh && mkdir -p /etc/aminer/conf-enabled && ln -sf /etc/aminer/conf-available/generic/ApacheAccessModel.py /etc/aminer/conf-enabled/ApacheAccessModel.py

ENTRYPOINT ["/bin/sh","/opt/run.sh"]

# Enable system Python packages while retaining isolated mode
RUN sed -i '1s/IsS/Is/' /usr/bin/aminer
RUN /usr/bin/python3 -I -c "import yaml; print(yaml.__version__)"

RUN apt-get update && apt-get install -y --install-recommends python3-pylibacl python3-yaml python3-scipy && rm -rf /var/lib/apt/lists/*

RUN /usr/bin/python3 -I -c "import yaml, posix1e, scipy; print('AMiner dependencies OK')"
