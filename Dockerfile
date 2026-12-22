FROM python:3.15-slim

# nmap gets raw-socket access as a file capability, so nothing else in the container needs root.
# NMAP_PRIVILEGED tells nmap (and sectest) to use it: SYN scans, ARP discovery, MAC vendors.
RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap ca-certificates libcap2-bin \
 && setcap cap_net_raw+eip "$(readlink -f "$(command -v nmap)")" \
 && apt-get purge -y libcap2-bin && apt-get autoremove -y \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 1000 --create-home sectest
ENV NMAP_PRIVILEGED=1

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir .

# Config is mounted at /config/config.yaml, reports land in /reports.
WORKDIR /data
RUN mkdir -p /reports && chown sectest:sectest /reports /data
VOLUME ["/config", "/reports"]
ENV SECTEST_REPORTS=/reports
EXPOSE 8787
USER sectest
ENTRYPOINT ["sectest", "-c", "/config/config.yaml"]
CMD ["serve"]
