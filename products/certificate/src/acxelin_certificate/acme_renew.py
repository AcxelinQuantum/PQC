"""Renew a QCertificate ACME server certificate using an existing account and an http-01 webroot."""
import datetime as dt
import http.client
import ipaddress
import json
import re
import ssl
import time
from contextlib import contextmanager
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from cryptography.x509.oid import ExtendedKeyUsageOID

from acxelin_core.config import env_passphrase
from acxelin_core.files import locked, write
from acxelin_core.pki import algorithm_of, general_names, generate, key_pem, now

from .acme import Problem, b64u, thumbprint, unb64u


def _integer(i):
    return b64u(i.to_bytes((i.bit_length() + 7) // 8, "big"))


def _account_key(data):
    if not data.lstrip().startswith(b"{"):
        return serialization.load_pem_private_key(data, None)
    jwk = json.loads(data)

    def integer(name):
        return int.from_bytes(unb64u(jwk[name]), "big")

    if jwk["kty"] == "EC" and jwk["crv"] == "P-256":
        return ec.derive_private_key(integer("d"), ec.SECP256R1())
    if jwk["kty"] == "RSA":
        return rsa.RSAPrivateNumbers(integer("p"), integer("q"), integer("d"), integer("dp"),
                                     integer("dq"), integer("qi"),
                                     rsa.RSAPublicNumbers(integer("e"), integer("n"))).private_key()
    raise ValueError("use an RSA or P-256 ACME account key")


def _address(url):
    u = urlsplit(url)
    if (u.scheme not in ("http", "https") or not u.hostname or u.username is not None
            or u.query or u.fragment or not u.path.startswith("/")):
        raise ValueError("expected an HTTPS ACME URL without credentials, query or fragment")
    return (u.scheme, u.hostname, u.port or (443 if u.scheme == "https" else 80)), u.path


class Client:
    def __init__(self, url, key, ca_file):
        self.origin, _ = _address(url)
        if self.origin[0] == "http":
            try:
                local = ipaddress.ip_address(self.origin[1]).is_loopback
            except ValueError:
                local = False
            if not local:
                raise ValueError("ACME renewal requires HTTPS except on a numeric loopback address")
        self.context = ssl.create_default_context(cafile=ca_file)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.key = key
        self.kid = None
        if isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP256R1):
            public = key.public_key().public_numbers()
            self.alg = "ES256"
            self.jwk = {"kty": "EC", "crv": "P-256", "x": b64u(public.x.to_bytes(32, "big")),
                        "y": b64u(public.y.to_bytes(32, "big"))}
        elif isinstance(key, rsa.RSAPrivateKey):
            public = key.public_key().public_numbers()
            self.alg = "RS256"
            self.jwk = {"kty": "RSA", "n": _integer(public.n), "e": _integer(public.e)}
        else:
            raise ValueError("use an RSA or P-256 ACME account key")
        self.directory = json.loads(self.request("GET", url)[0])
        account, headers = self.post(self.directory["newAccount"], {"onlyReturnExisting": True})
        if account["status"] != "valid":
            raise ValueError("the ACME account is inactive")
        self.kid = headers["Location"]
        if _address(self.kid)[0] != self.origin:
            raise ValueError("the ACME account URL points to a different server")
        if self.post(self.kid)[0]["status"] != "valid":
            raise ValueError("the ACME account is inactive")

    def request(self, method, url, body=None):
        origin, resource = _address(url)
        if origin != self.origin:
            raise ValueError("the ACME resource points to a different server")
        scheme, host, port = origin
        if scheme == "https":
            conn = http.client.HTTPSConnection(host, port, timeout=10, context=self.context)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=10)
        try:
            headers = {"Content-Type": "application/jose+json"} if body is not None else {}
            conn.request(method, resource, body, headers)
            response = conn.getresponse()
            if not 200 <= response.status < 300:
                raise ValueError(f"ACME {method} {resource} returned HTTP {response.status}")
            data = response.read(1024 * 1024 + 1)
            if len(data) > 1024 * 1024:
                raise ValueError("the ACME response is too large")
            return data, response.headers
        finally:
            conn.close()

    def post(self, url, payload=None, *, pem=False):
        _, headers = self.request("HEAD", self.directory["newNonce"])
        protected = {"alg": self.alg, "nonce": headers["Replay-Nonce"], "url": url}
        if self.kid:
            protected["kid"] = self.kid
        else:
            protected["jwk"] = self.jwk
        p = b64u(json.dumps(protected).encode())
        body = "" if payload is None else b64u(json.dumps(payload).encode())
        signed = f"{p}.{body}".encode()
        if self.alg == "ES256":
            r, s = utils.decode_dss_signature(self.key.sign(signed, ec.ECDSA(hashes.SHA256())))
            sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        else:
            sig = self.key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
        data, headers = self.request("POST", url, json.dumps({"protected": p, "payload": body, "signature": b64u(sig)}))
        return (data if pem else json.loads(data)), headers


@contextmanager
def _token(webroot, token, jwk):
    if not re.fullmatch(r"[A-Za-z0-9_-]{22,128}", token):
        raise ValueError("the ACME server returned an invalid http-01 token")
    folder = webroot.resolve(strict=True) / ".well-known" / "acme-challenge"
    if folder.resolve() != folder:
        raise ValueError("the http-01 directory must be inside the webroot without symlinks")
    folder.mkdir(parents=True, exist_ok=True)
    file = folder / token
    stream = file.open("xb")
    try:
        with stream:
            stream.write(f"{token}.{thumbprint(jwk)}".encode("ascii"))
        yield
    finally:
        file.unlink()


def _poll(client, url, waiting, expected):
    deadline = time.monotonic() + 30
    while True:
        body, _ = client.post(url)
        if body["status"] == expected:
            return body
        if body["status"] not in waiting or time.monotonic() >= deadline:
            raise ValueError(f"ACME did not reach the required status ({expected})")
        time.sleep(0.25)


def _order(client, names, csr, webroot):
    identifiers = [{"type": "ip" if isinstance(name, x509.IPAddress) else "dns", "value": str(name.value)}
                   for name in names]
    order, headers = client.post(client.directory["newOrder"], {"identifiers": identifiers})
    order_url = headers["Location"]
    for url in order["authorizations"]:
        auth, _ = client.post(url)
        if auth.get("identifier") not in identifiers or auth.get("wildcard"):
            raise ValueError("ACME returned an unexpected authorization identifier")
        if auth["status"] == "valid":
            continue
        if auth["status"] != "pending":
            raise ValueError("the ACME authorization is inactive or expired")
        challenge = next((c for c in auth["challenges"] if c["type"] == "http-01"), None)
        if not challenge:
            raise ValueError("the ACME server did not offer http-01")
        with _token(webroot, challenge["token"], client.jwk):
            client.post(challenge["url"], {})
            _poll(client, url, {"pending"}, "valid")
    order = _poll(client, order_url, {"pending"}, "ready")
    order, _ = client.post(order["finalize"], {"csr": b64u(csr)})
    if order["status"] != "valid":
        order = _poll(client, order_url, {"processing"}, "valid")
    return client.post(order["certificate"], pem=True)[0]


def _san(cert):
    try:
        entries = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        raise ValueError("the certificate has no subject alternative names") from None
    if not entries or any(not isinstance(n, (x509.DNSName, x509.IPAddress)) or str(n.value).startswith("*.")
                          for n in entries):
        raise ValueError("http-01 renewal needs DNS names or IP addresses and cannot renew wildcards")
    return general_names([str(n.value).lower() for n in entries])


def _public(key):
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def renew(args):
    active = args.dir / "tls.pem"
    with locked(args.dir, filename=".acme-renew.lock"):
        current = active.read_bytes()
        leaf, *old_chain = x509.load_pem_x509_certificates(current)
        if leaf.not_valid_after_utc > now() + dt.timedelta(days=args.within_days):
            return False
        if not algorithm_of(leaf.public_key()) or not old_chain:
            raise ValueError("tls.pem must contain an ML-DSA certificate, its issuing chain and its private key")
        password = env_passphrase(args.key_passphrase_env)
        if b"-----BEGIN ENCRYPTED PRIVATE KEY-----" in current and not password:
            raise ValueError("the TLS key is encrypted; set --key-passphrase-env")
        try:
            old_key = serialization.load_pem_private_key(current, password)
            if _public(old_key.public_key()) != _public(leaf.public_key()):
                raise ValueError("tls.pem contains a key for a different certificate")
        except (TypeError, ValueError, UnsupportedAlgorithm):
            raise ValueError("cannot load a matching TLS key from tls.pem with the given passphrase") from None
        names = _san(leaf)
        key = generate("ML-DSA-87")
        csr = (x509.CertificateSigningRequestBuilder()
               .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, str(names[0].value))]))
               .add_extension(x509.SubjectAlternativeName(names), critical=False).sign(key, None))
        try:
            client = Client(args.server, _account_key(args.account.read_bytes()), args.server_ca)
            pem = _order(client, names, csr.public_bytes(serialization.Encoding.DER), args.webroot)
            new, *chain = x509.load_pem_x509_certificates(pem)
            if (not chain or chain[-1] != old_chain[-1] or _public(new.public_key()) != _public(key.public_key())
                    or set(_san(new)) != set(names) or new.not_valid_after_utc <= leaf.not_valid_after_utc):
                raise ValueError("ACME returned an unexpected certificate, chain or expiration")
            certs = [new, *chain]
            instant = now()
            for cert, issuer in zip(certs, chain):
                if (not issuer.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                        or not issuer.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign):
                    raise ValueError("ACME returned a chain with a certificate that cannot issue certificates")
                cert.verify_directly_issued_by(issuer)
            if (new.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                    or ExtendedKeyUsageOID.SERVER_AUTH not in
                    new.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value):
                raise ValueError("ACME did not return a server certificate")
            if any(not cert.not_valid_before_utc <= instant < cert.not_valid_after_utc for cert in certs):
                raise ValueError("ACME returned a chain outside its validity period")
        except (KeyError, IndexError, TypeError, AttributeError, InvalidSignature, UnsupportedAlgorithm,
                http.client.HTTPException, x509.ExtensionNotFound, Problem) as e:
            raise ValueError("invalid ACME response, account key or certificate chain") from e
        replacement = b"".join(cert.public_bytes(serialization.Encoding.PEM) for cert in certs)
        write(active, replacement + key_pem(key, password), secret=True)
    return True
