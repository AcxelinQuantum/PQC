# Debian 13 ships OpenSSL 3.5, so EST and the console's checks speak post-quantum TLS with the system libssl.
# Pinned by digest so a rebuild uses the same base; Dependabot proposes updates.
# Build from the repository root: docker build -f products/certificate/deploy/Dockerfile -t acxelin-qcertificate .
ARG BASE=python:3.13-slim-trixie@sha256:7c61056e61ac89e852de05f3dc6fa51a6dd2181797bceed46aa725dd7cb2cd3b
FROM ${BASE}
# Apply distribution security updates even when the pinned base predates their publication.
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 10001 --home /srv acxelin
COPY core /src/core
COPY products/certificate /src/certificate
# pip is not needed at run time and carries its own vendored packages, so it leaves the image.
RUN pip install --no-cache-dir /src/core /src/certificate && rm -rf /src && pip uninstall -y pip && acxelin-qcertificate doctor
# The authority, what it issued and the console's token live here; mount a volume to keep them.
RUN mkdir -p /data && chown acxelin /data
ENV ACXELIN_QCERTIFICATE_HOME=/data/console
VOLUME /data
USER acxelin
WORKDIR /data
EXPOSE 8903 9443 14000
ENTRYPOINT ["acxelin-qcertificate"]
CMD ["--help"]
