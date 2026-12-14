FROM ubuntu:22.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl gnupg procps python3 && printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d && chmod +x /usr/sbin/policy-rc.d && curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg && chmod 644 /usr/share/keyrings/wazuh.gpg && echo 'deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main' >/etc/apt/sources.list.d/wazuh.list && apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y wazuh-manager && rm -rf /var/lib/apt/lists/*
RUN cp /var/ossec/etc/ossec.conf /opt/wazuh-package.conf
COPY wazuh/ossec.conf /var/ossec/etc/ossec.conf
COPY wazuh/preserve_lists.py /opt/preserve_lists.py
RUN python3 /opt/preserve_lists.py
COPY wazuh/local_rules.xml /var/ossec/etc/rules/local_rules.xml
COPY wazuh/run.sh /opt/run.sh
RUN chown root:wazuh /var/ossec/etc/ossec.conf /var/ossec/etc/rules/local_rules.xml && chmod 640 /var/ossec/etc/ossec.conf /var/ossec/etc/rules/local_rules.xml && sed -i 's/\r$//' /opt/run.sh
ENTRYPOINT ["/bin/sh","/opt/run.sh"]
