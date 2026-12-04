"""Bundles: a common service behind the post-quantum edge, generated as a Docker Compose project in one command."""
import os
import shutil
from pathlib import Path

from acxelin_core.pki import CAError, encrypted, general_names, write
from cryptography import x509

from . import __version__

EDGE_UID = 10001
SERVICES = {
    "nginx": {"image": "nginx:stable", "port": 80, "public": 443, "volume": None,
              "use": "https://{host}/ with a client that verifies ML-DSA (OpenSSL 3.5+, `acxelin-qguard connect`). For browser/public-CA "
                     "clients use policy = \"transition\" with fallback_cert and fallback_key (a trusted classical certificate)"},
    "postgres": {"image": "postgres:17", "port": 5432, "public": 5433, "volume": "/var/lib/postgresql/data",
                 "env": {"POSTGRES_PASSWORD": "${POSTGRES_PASSWORD:?set POSTGRES_PASSWORD}"},
                 "use": "psql \"host={host} port=5433 sslmode=verify-full sslrootcert=CA-CERTIFICATE sslnegotiation=direct\" "
                        "(libpq 17+; the client's OpenSSL must be 3.5+ to negotiate ML-KEM, or connect through `acxelin-qguard edge --mode originate`)"},
    "pgvector": {"image": "pgvector/pgvector:pg17", "port": 5432, "public": 5433, "volume": "/var/lib/postgresql/data",
                 "env": {"POSTGRES_PASSWORD": "${POSTGRES_PASSWORD:?set POSTGRES_PASSWORD}"},
                 "use": "as postgres; then CREATE EXTENSION vector;"},
    "mqtt": {"image": "eclipse-mosquitto:2", "port": 1883, "public": 8883, "volume": "/mosquitto/data",
             "config": "listener 1883\nallow_anonymous false\npassword_file /mosquitto/config/passwd\npersistence true\npersistence_location /mosquitto/data/\n",
             "use": "mosquitto_pub -h {host} -p 8883 --cafile CA-CERTIFICATE -t test -m hi -u USER -P PASS (clients need OpenSSL 3.5+ for ML-KEM)"},
}


def create(service, out, host, cert, key, require_client_cert=False, policy="strict", client_ca=None, crl=None):
    """Write docker-compose.yml, edge.toml and a copy of the service's certificate (and, for mutual TLS, the client authority and
    its revocation list) into `out`. The certificate is the customer's: QCertificate or any ML-DSA CA issues it."""
    if service not in SERVICES:
        raise CAError(f"unknown service {service}; choose from {', '.join(SERVICES)}")
    s, out = SERVICES[service], Path(out)
    if (out / "docker-compose.yml").exists():
        raise CAError(f"{out} already has a bundle")
    taken = [n for n in ("edge.toml", "README.txt", "mosquitto.conf", "passwd", "edge", "pki") if (out / n).exists()]
    if taken:
        raise CAError(f"{out} already has {', '.join(taken)}; give the bundle a new folder (--out) so nothing there is replaced")
    general_names([host])
    leaf = _covers(Path(cert), host)
    _check_key(Path(key), leaf, Path(cert))
    if require_client_cert and not (client_ca and crl):
        raise CAError("mutual TLS needs --client-ca (the ca.crt of the authority that issues client certificates) and --crl (its crl.pem)")
    fresh = not out.exists()
    try:
        return _create(service, s, out, host, Path(cert), Path(key), require_client_cert, policy, client_ca, crl, leaf)
    except BaseException:
        if fresh:
            shutil.rmtree(out, ignore_errors=True)
        raise


def _covers(chain, host):
    """The first certificate in `chain`, which must name `host` (DNS name or IP address)."""
    import ipaddress
    try:
        leaf = x509.load_pem_x509_certificates(chain.read_bytes())[0]
    except (OSError, ValueError, IndexError) as e:
        raise CAError(f"{chain} is not a certificate chain: {e}") from None
    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns = san.get_values_for_type(x509.DNSName)
        ips = [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        dns, ips = [], []
    try:
        target_ip = str(ipaddress.ip_address(host))
        ok = target_ip in ips
    except ValueError:
        ok = host.lower() in (n.lower() for n in dns)
    if not ok:
        listed = ", ".join(dns + ips) or "no DNS name or IP address"
        raise CAError(f"{chain} is for {listed}, not {host}: issue one for {host} (acxelin-qcertificate issue server {host})")
    return leaf


def _check_key(key_path, leaf, cert_path):
    from cryptography.hazmat.primitives import serialization
    if not key_path.is_file():
        raise CAError(f"{key_path} is not a private key file: give the key.pem issued alongside {cert_path}")
    if encrypted(key_path):
        raise CAError(f"{key_path} is encrypted with a passphrase, which the edge in the container could not open: give it an "
                      "unencrypted key (QCertificate issues one unless asked otherwise), kept owner-only")
    try:
        priv = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    except (OSError, ValueError, TypeError) as e:
        raise CAError(f"{key_path} is not a PEM private key: {e}") from None
    pub = lambda k: k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if pub(priv.public_key()) != pub(leaf.public_key()):
        raise CAError(f"{key_path} does not match the certificate in {cert_path}: give the key.pem issued alongside it")


def _create(service, s, out, host, cert, key, require_client_cert, policy, client_ca, crl, leaf):
    write(out / "edge" / "chain.pem", cert.read_bytes())
    write(out / "edge" / "key.pem", key.read_bytes(), secret=True)
    if hasattr(os, "chown") and os.geteuid() == 0:
        os.chown(out / "edge" / "key.pem", EDGE_UID, EDGE_UID)
    mtls = ""
    if require_client_cert:
        write(out / "pki" / "ca.crt", Path(client_ca).read_bytes())
        write(out / "pki" / "crl.pem", Path(crl).read_bytes())
        mtls = 'ca = "/pki/ca.crt"\nrequire_client_cert = true\ncrl = "/pki/crl.pem"\n'
    write(out / "edge.toml", (f'[metrics]\nlisten = "0.0.0.0:9100"\n\n[[edge]]\nname = "{service}"\nmode = "terminate"\n'
                              f'listen = "0.0.0.0:{s["public"]}"\ntarget = "{service}:{s["port"]}"\npolicy = "{policy}"\n'
                              f'cert = "/edge/chain.pem"\nkey = "/edge/key.pem"\n{mtls}').encode())
    lines = ["# " + service + " behind the post-quantum edge. Only the edge is published; the service is not reachable from outside.",
             "services:",
             f"  {service}:", f"    image: {s['image']}", "    restart: unless-stopped"]
    if s.get("env"):
        lines += ["    environment:"] + [f'      {k}: "{v}"' for k, v in s["env"].items()]
    volumes = [f"      - data:{s['volume']}"] if s["volume"] else []
    if "config" in s:
        write(out / "mosquitto.conf", s["config"].encode())
        write(out / "passwd", b"")
        volumes += ["      - ./mosquitto.conf:/mosquitto/config/mosquitto.conf:ro", "      - ./passwd:/mosquitto/config/passwd:ro"]
    if volumes:
        lines += ["    volumes:"] + volumes
    lines += ["  edge:", f"    image: ghcr.io/acxelinquantum/acxelin-qguard:{__version__}", '    command: ["edge", "--config", "/etc/acxelin-tls/edge.toml"]',
              "    restart: unless-stopped", f"    depends_on: [{service}]", f'    ports: ["{s["public"]}:{s["public"]}"]', "    volumes:",
              "      - ./edge.toml:/etc/acxelin-tls/edge.toml:ro", "      - ./edge:/edge:ro"] + (["      - ./pki:/pki:ro"] if require_client_cert else [])
    if s["volume"]:
        lines += ["volumes:", "  data:"]
    write(out / "docker-compose.yml", ("\n".join(lines) + "\n").encode())
    notes = [] if hasattr(os, "chown") and os.geteuid() == 0 else [
        "", f"The edge runs as uid {EDGE_UID}: on Linux run `sudo chown {EDGE_UID} edge/key.pem` before starting."]
    if require_client_cert:
        notes += ["", "Mutual TLS checks pki/crl.pem, and an expired CRL locks everyone out (fail closed).",
                  "Keep it fresh: copy the authority's crl.pem over pki/crl.pem after `acxelin-qcertificate maintain` runs (daily), "
                  "or set crl_url in edge.toml to the address `acxelin-qcertificate publish` serves it on."]
    notes += ["", "Create MQTT users first: docker run --rm -v $PWD:/w eclipse-mosquitto:2 mosquitto_passwd -b /w/passwd USER PASS"] if service == "mqtt" else []
    ends = leaf.not_valid_after_utc.date().isoformat()
    write(out / "README.txt", "\n".join([
        f"{service} behind post-quantum TLS ({policy} policy{', mutual TLS' if require_client_cert else ''})", "",
        "1. Build the QGuard image (it isn't published yet), in a checkout of the repository:", f"   docker build -f products/tls/deploy/Dockerfile -t ghcr.io/acxelinquantum/acxelin-qguard:{__version__} .",
        "2. docker compose up -d", f"3. Connect: {s['use'].format(host=host)}", f"4. Check:   acxelin-qguard connect {host}:{s['public']} --ca CA-CERTIFICATE", "",
        f"Certificate: edge/chain.pem and edge/key.pem, copied from {cert} and {key}; it ends on {ends}.",
        "Renew it where it was issued (acxelin-qcertificate renew SERIAL, or the QCertificate console), then copy the new chain.pem",
        "and key.pem into edge/: the edge picks them up without a restart.", *notes, ""]).encode())
    return out
