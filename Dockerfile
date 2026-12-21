FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir .

# Config is mounted at /config/config.yaml, reports land in /reports.
WORKDIR /data
VOLUME ["/config", "/reports"]
ENV SECTEST_REPORTS=/reports
EXPOSE 8787
ENTRYPOINT ["sectest", "-c", "/config/config.yaml"]
CMD ["serve"]
