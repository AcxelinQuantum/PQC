"""TLS 1.3 + mTLS: the edge, its bundles, and a test server and client."""
import logging
import os
import re
import socket
import sys
import tempfile
import threading
from pathlib import Path

from acxelin_core import tls
from acxelin_core.cli import run_until_signal, show
from acxelin_core.config import env_passphrase
from acxelin_core.http import ConfigWatch, explain, hostport

from . import policies
from .bundles import SERVICES
from .common import policy, tls_client_args

log = logging.getLogger("acxelin_tls.edge")



def unescape(text):
    """`--send` text with \\r, \\n, \\t and \\\\ turned into what they stand for, as the manual writes requests."""
    return re.sub(r"\\([rnt\\])", lambda m: {"r": "\r", "n": "\n", "t": "\t", "\\": "\\"}[m.group(1)], text)

def cmd_tls(a):
    if a.cmd == "serve":
        from acxelin_core.server import Server
        if a.crl and not a.ca:
            raise ValueError("--crl checks client certificates, so it needs --ca (the CA that issues them) and --require-client-cert")
        make = lambda: tls.server_context(policies.policy(a.policy), a.cert, a.key, a.ca, a.require_client_cert, env_passphrase(a.key_passphrase_env))

        def echo(conn, addr):
            while data := conn.recv(timeout=300):
                conn.sendall(data)

        srv = Server(hostport(a.listen), make, echo, watch=[a.cert, a.key, a.ca], crl=a.crl, ca=a.ca, name="serve")
        run_until_signal(srv.serve_forever, srv.stop)
        return 0
    from .connection import key_name, verdict, why_failed
    host, port = hostport(a.target, "")
    with tempfile.TemporaryDirectory() as tmp:
        ca = a.ca or tls.public_roots(Path(tmp) / "public-roots.pem")  # no --ca: trust what this computer trusts, as a browser does
        ctx = tls.client_context(policies.policy(a.policy), ca, a.cert, a.key, env_passphrase(a.key_passphrase_env))
    ctx.request_staple = True
    try:
        conn = tls.connect(host, port, ctx, a.server_name, a.timeout)
    except socket.gaierror as e:
        raise tls.TLSError(f"{host}: {explain(e)}; connect by address and name the certificate with --server-name {host}") from None
    except tls.TLSError as e:
        raise tls.TLSError(why_failed(host, port, a.server_name, a.policy, e, public=not a.ca)) from None
    with conn:
        out = conn.info()
        out["verdict"] = verdict(out)
        if a.json:
            out["peer_key_name"] = key_name(out.get("peer_key"))
        else:
            out["peer_key"] = key_name(out.get("peer_key"))
        out["ocsp"] = _staple(conn)
        if a.send is None and (refused := _refused(conn)):
            raise tls.TLSError(refused)
        if a.send is not None:
            try:
                conn.sendall(unescape(a.send).encode())
                reply = conn.recv()
                while reply and (more := _more(conn)):
                    reply += more
            except (tls.TLSError, OSError) as e:
                reply, out["error"] = b"", explain(e)
            if not reply:
                raise tls.TLSError("the server closed the connection right after the handshake: either it refused our client certificate "
                                   "(missing, untrusted or revoked), or the service behind it is down (see the server's log)"
                                   f"{': ' + out['error'] if out.get('error') else ''}")
            out["reply"] = reply.decode(errors="replace")
    show(out, a.json)
    return 0


def _staple(conn):
    """What the OCSP answer the server stapled says about its certificate, or that it stapled none."""
    from acxelin_core.pki import CAError, ocsp
    der, chain = conn.staple, conn.peer_chain()
    if not der:
        return "none stapled"
    if len(chain) < 2:
        return "stapled, but not checked (the server's chain was not verified)"
    try:
        status = ocsp.check(der, chain[0], chain[1])
    except CAError as e:
        return f"stapled but not usable: {e}"
    from cryptography.x509 import ocsp as x509_ocsp
    until = x509_ocsp.load_der_ocsp_response(der).next_update_utc
    return f"{status.name.lower()}, signed by the CA, valid until {until:%Y-%m-%d %H:%M} UTC"


def _refused(conn):
    """In TLS 1.3 a server refuses a client certificate after the client's handshake is done: the refusal is the first read."""
    try:
        if conn.recv(timeout=1.5) == b"":
            return ("the server closed the connection right after the handshake: either it refused our client certificate "
                    "(untrusted or revoked), or the service behind it is down")
    except tls.TLSError as e:
        if "alert certificate required" in str(e).lower():
            return f"the server refused the connection because a client certificate is required: {e}"
        return None if "timed out" in str(e) else f"the server refused the connection: {e}"
    return None


def _more(conn):
    """The rest of a reply that arrives in several pieces: read until the server closes or is quiet for a second."""
    try:
        return conn.recv(timeout=1.0)
    except (tls.TLSError, OSError):
        return b""


def cmd_edge(a):
    from .edge import WORKER, Edge, Route, Workers, load_config, reconcile, report, serve_metrics
    if not (a.config or a.target):
        raise ValueError("edge needs --config or --target")
    if a.config:
        routes, metrics = load_config(a.config)
        metrics = metrics or a.metrics
    else:
        listen = a.listen or ("127.0.0.1:8443" if a.mode == "originate" else "[::]:8443")  # an open originate port tunnels anyone in
        routes = [Route(name="edge", mode=a.mode, listen=listen, target=a.target, policy=a.policy, cert=a.cert or "", key=a.key or "",
                        key_passphrase_env=a.key_passphrase_env or "", ca=a.ca or "", require_client_cert=a.require_client_cert,
                        crl=a.crl or "", crl_url=a.crl_url or "", server_name=a.server_name or "", proxy_protocol=a.proxy_protocol,
                        fallback_cert=a.fallback_cert or "", fallback_key=a.fallback_key or "", max_connections=a.max_connections,
                        max_per_client=a.max_per_client, max_rate_per_client=a.max_rate_per_client, shadow=a.shadow,
                        forwarded_headers=a.forwarded_headers, http2=a.http2)]
        metrics = a.metrics
    if a.workers < 1:
        raise ValueError("--workers must be 1 or more")
    worker = bool(os.environ.get(WORKER))
    shared = a.workers > 1 or worker
    if shared:
        if any(hostport(r.listen)[1] == 0 for r in routes):
            raise ValueError("--workers needs a fixed listen port, not 0")
        if not sys.platform.startswith("linux"):
            raise ValueError("--workers needs Linux, where the kernel spreads connections over the processes (SO_REUSEPORT)")
    from acxelin_core.server import open_files
    open_files(sum(2 * r.max_connections for r in routes) + 64)
    edges = [Edge(r).bind(reuse_port=shared) for r in routes]
    workers = Workers(a.workers) if a.workers > 1 and not worker else None
    if worker:
        threading.Thread(target=report, args=(edges,), daemon=True).start()
    elif metrics:
        serve_metrics(metrics, edges, workers)
    for e in edges:
        threading.Thread(target=e.serve_forever, daemon=True, name=e.route.name).start()
    def apply(new):
        reconcile(edges, new[0], shared)
        if (new[1] or a.metrics) != metrics:
            log.warning("the [metrics] listen address changed to %s; restart the edge to move it (it stays on %s)", new[1], metrics)
    watch = ConfigWatch(a.config, load_config, apply) if a.config else None
    done = threading.Event()

    def stop():
        if watch:
            watch.stop()
        for e in list(edges):
            e.stop()
        if workers:
            workers.stop()
        done.set()
    run_until_signal(done.wait, stop, watch.poke if watch else None)
    return 0


def cmd_bundle(a):
    from .bundles import create
    out = create(a.service, a.out or f"{a.service}-pqc", a.host, a.cert, a.key, a.mtls, a.policy, a.client_ca, a.crl)
    print((out / "README.txt").read_text())
    return 0

def add(sub):
    t = sub
    p = t.add_parser("edge", help="post-quantum TLS in front of any TCP service, or a tunnel to one")
    p.set_defaults(func=cmd_edge)
    p.add_argument("--config", help="TOML file with [[edge]] routes; replaces the flags below")
    p.add_argument("--mode", choices=["terminate", "originate"], default="terminate",
                   help="terminate: post-quantum TLS in front of --target; originate: plain local clients reach a remote edge at --target")
    p.add_argument("--listen", help="host:port (default: terminate on every interface, port 8443; originate on this machine only, 127.0.0.1:8443)")
    p.add_argument("--target", help="upstream host:port (terminate) or remote edge host:port (originate)")
    policy(p)
    for flag, text in (("--cert", "the edge's certificate chain (chain.pem)"), ("--key", "its private key (key.pem)"),
                       ("--key-passphrase-env", "the key's passphrase is in this environment variable"),
                       ("--ca", "CA certificate that client certificates (terminate) or the remote edge (originate) must chain to"),
                       ("--crl", "refuse certificates revoked in this CRL file"),
                       ("--crl-url", "fetch the CRL from here every minute (from `acxelin-qcertificate publish`), into --crl"),
                       ("--server-name", "originate: the name in the remote edge's certificate, if not its host"),
                       ("--metrics", "host:port for /metrics (Prometheus), /healthz and /status, e.g. 127.0.0.1:9100")):
        p.add_argument(flag, help=text)
    p.add_argument("--fallback-cert", help="with --policy transition: a trusted classical certificate, preferred for dual-capability clients")
    p.add_argument("--max-connections", type=int, default=512, help="open connections per route before new ones are refused (default 512)")
    p.add_argument("--max-per-client", type=int, default=0,
                   help="once the edge is half full, connections one address may hold (default: an eighth of --max-connections)")
    p.add_argument("--max-rate-per-client", type=float, default=50.0,
                   help="new connections a second one address may open (default 50, bursts of twice that); 0: no limit, "
                        "for an edge behind a load balancer, where every client has the balancer's address")
    p.add_argument("--fallback-key", help="the fallback certificate's private key")
    p.add_argument("--shadow", action="store_true", help="use transition TLS and log which clients strict or cnsa2 would refuse. "
                                                       "Certificate checks, including mutual TLS, still apply")
    p.add_argument("--require-client-cert", action="store_true", help="mutual TLS")
    p.add_argument("--proxy-protocol", action="store_true", help="send a PROXY v1 header so the upstream sees the client address")
    p.add_argument("--forwarded-headers", action="store_true",
                   help="for a web app (HTTP/1.x): add X-Forwarded-For, -Proto and -Host, removing any the visitor sent, so the app "
                        "sees the visitor's address and builds https links")
    p.add_argument("--http2", action="store_true",
                   help="offer HTTP/2 (h2) and relay it unchanged to a --target that speaks HTTP/2 without TLS (h2c); not with --forwarded-headers")
    p.add_argument("--workers", type=int, default=1, help="processes sharing the listen ports, e.g. one per CPU core (Linux)")
    p = t.add_parser("bundle", help="nginx, postgres, pgvector or mqtt behind the edge, with your certificate and a compose file")
    p.set_defaults(func=cmd_bundle)
    p.add_argument("service", choices=list(SERVICES))
    p.add_argument("--host", required=True, help="the name clients use; goes in the certificate")
    p.add_argument("--out", help="folder to create (default: SERVICE-pqc)")
    p.add_argument("--cert", required=True, help="the service's ML-DSA certificate chain for --host (chain.pem, from acxelin-qcertificate or any ML-DSA CA)")
    p.add_argument("--key", required=True, help="its private key (key.pem, unencrypted: the edge in the container reads it)")
    p.add_argument("--mtls", action="store_true", help="clients must present a certificate from --client-ca")
    p.add_argument("--client-ca", help="with --mtls: the certificate of the authority that issues client certificates (ca.crt)")
    p.add_argument("--crl", help="with --mtls: that authority's revocation list (crl.pem)")
    policy(p)
    p = t.add_parser("serve", help="an echo server, for testing clients")
    p.set_defaults(func=cmd_tls)
    p.add_argument("--listen", default="[::]:8443", help="host:port (default: every interface, IPv4 and IPv6, port 8443)")
    p.add_argument("--cert", required=True, help="chain.pem")
    p.add_argument("--key", required=True)
    p.add_argument("--key-passphrase-env")
    p.add_argument("--ca", help="CA that signs client certificates")
    p.add_argument("--require-client-cert", action="store_true", help="mutual TLS")
    p.add_argument("--crl", help="refuse revoked client certificates")
    policy(p)
    p = t.add_parser("connect", help="check a connection: is the key exchange quantum-safe, and the certificate; optionally send a message")
    p.set_defaults(func=cmd_tls)
    tls_client_args(p)
    p.add_argument("--ca", help="the CA file the server's certificate must chain to (default: the public authorities this computer trusts)")
    p.add_argument("--cert", help="client certificate, for mutual TLS")
    p.add_argument("--key")
    p.add_argument("--key-passphrase-env")
    p.add_argument("--send", help="message to send; the reply is printed")
