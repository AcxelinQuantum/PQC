# Build from the repository root.
ARG BASE=python:3.13-slim-trixie@sha256:7c61056e61ac89e852de05f3dc6fa51a6dd2181797bceed46aa725dd7cb2cd3b
FROM ${BASE}
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 10001 --home /data verifier && mkdir /data && chown verifier /data
COPY core /src/core
COPY products/verify /src/verify
RUN pip install --no-cache-dir /src/core "/src/verify[mcp]" && rm -rf /src && pip uninstall -y pip
VOLUME /data
USER verifier
WORKDIR /data
ENTRYPOINT ["acxelin-qverify", "--home", "/data"]
CMD ["doctor"]
