FROM python:3.15.3-slim-trixie

# nmap and tcpdump get raw-socket access as a file capability, so nothing else in the container needs root.
# NMAP_PRIVILEGED tells nmap (and sectest) to use it: SYN scans, ARP discovery, MAC vendors.
# tcpdump only listens (the traffic check); it never sends.
RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap tcpdump ca-certificates libcap2-bin \
 && setcap cap_net_raw+eip "$(readlink -f "$(command -v nmap)")" \
 && setcap cap_net_raw+eip "$(readlink -f "$(command -v tcpdump)")" \
 && apt-get purge -y libcap2-bin && apt-get autoremove -y \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 1000 --create-home sectest
ENV NMAP_PRIVILEGED=1

# uv installs the exact versions in uv.lock into /app/.venv, so every build gets the same packages.
COPY --from=ghcr.io/astral-sh/uv:0.14.0 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=/app/.venv
WORKDIR /app
# Dependencies get their own layer, keyed only on the lockfile, so editing the code doesn't
# reinstall them. The cache mount keeps uv's downloads between builds without putting them in the image.
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev --no-install-project

COPY README.md ./
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev --no-editable
ENV PATH=/app/.venv/bin:$PATH

# Config is mounted at /config/config.yaml, reports land in /reports.
WORKDIR /data
RUN mkdir -p /reports && chown sectest:sectest /reports /data
VOLUME ["/config", "/reports"]
ENV SECTEST_REPORTS=/reports
EXPOSE 8787
USER sectest
ENTRYPOINT ["sectest", "-c", "/config/config.yaml"]
CMD ["serve"]
