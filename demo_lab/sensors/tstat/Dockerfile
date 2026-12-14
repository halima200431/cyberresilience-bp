FROM ubuntu:22.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends build-essential git ca-certificates libpcap-dev libldns-dev libssl-dev librrd-dev iproute2 && rm -rf /var/lib/apt/lists/*
ARG TSTAT_REF=master
RUN git clone --depth 1 --branch "$TSTAT_REF" https://github.com/Tstat-TCP-STatistic-and-Analysis-Tool/tstat.git /src/tstat && cd /src/tstat && git rev-parse HEAD >/etc/tstat-source-revision && make -j2 && install -m 0755 tstat/tstat /usr/local/bin/tstat
COPY tstat/runtime.conf /etc/resilix-tstat.conf
COPY interface.sh /opt/interface.sh
COPY tstat/run.sh /opt/run.sh
RUN sed -i 's/\r$//' /opt/*.sh /etc/resilix-tstat.conf
ENTRYPOINT ["/bin/sh","/opt/run.sh"]

RUN sed -i '/^[[:space:]]*[*]fp_ref = fopen (logfile, "a");/a\  if (*fp_ref != NULL) setvbuf(*fp_ref, NULL, _IONBF, 0);' /src/tstat/tstat/tstat.c && grep -F 'setvbuf(*fp_ref, NULL, _IONBF, 0)' /src/tstat/tstat/tstat.c && make -C /src/tstat -j2 && install -m 0755 /src/tstat/tstat/tstat /usr/local/bin/tstat
