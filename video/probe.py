"""The test client the QGuard and QCertificate films show in their terminals: one TLS 1.3 request, through core's OpenSSL 3.5
binding, printed as the terminal shows it.

    python video/probe.py HOST[:PORT] --name NAME --ca CA [--groups GROUPS] [--cert CERT --key KEY]
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core" / "src"))

PQ = "MLKEM1024:X25519MLKEM768"


def request(host, port, name, ca, groups=PQ, cert=None, key=None):
    """(ok, lines): the handshake's key exchange and certificate key, then the reply's status line and body, or the refusal."""
    from acxelin_core import tls
    ctx = tls.Context(False, groups, None, "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256",
                      cert=str(cert) if cert else None, key=str(key) if key else None, ca=str(ca))
    try:
        with tls.connect(host, port, ctx, name, 5.0) as c:
            info = c.info()
            c.sendall(f"GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
            raw = c.recv(timeout=5.0)
            if not raw:
                return False, [{"text": "refused: the server closed the connection after the handshake", "kind": "bad"}]
            head = raw.decode("utf-8", "replace").split("\r\n")
            return True, [{"text": f"TLS 1.3 · {info.get('group')} · {info.get('peer_key')}", "kind": "dim"},
                          {"text": head[0], "kind": "ok"}, {"text": head[-1].strip(), "kind": "out"}]
    except (tls.TLSError, OSError) as e:
        return False, [{"text": "refused: " + str(e).splitlines()[0].replace("handshake failed: ", ""), "kind": "bad"}]
    finally:
        ctx.close()


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("target")
    a.add_argument("--name", required=True)
    a.add_argument("--ca", required=True)
    a.add_argument("--groups", default=PQ)
    a.add_argument("--cert")
    a.add_argument("--key")
    args = a.parse_args()
    host, _, port = args.target.partition(":")
    ok, lines = request(host, int(port or 443), args.name, args.ca, args.groups, args.cert, args.key)
    for line in lines:
        print(line["text"])
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
