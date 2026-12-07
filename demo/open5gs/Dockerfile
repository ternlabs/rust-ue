# Open5GS 5G core for the demo: the Open5GS project's own Ubuntu packages
# (Launchpad PPA open5gs/latest), every network function in one container.
# The subscriber database is a separate MongoDB container (compose.yml).
ARG OS_VERSION=26.04
FROM ubuntu:${OS_VERSION}

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends software-properties-common gpg-agent \
    && add-apt-repository -y ppa:open5gs/latest \
    && apt-get update \
    && apt-get install -y --no-install-recommends open5gs iproute2 iptables iputils-ping netcat-openbsd \
    && apt-get purge -y software-properties-common gpg-agent && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

COPY entrypoint.sh /usr/local/bin/open5gs-entrypoint.sh
ENTRYPOINT ["open5gs-entrypoint.sh"]
