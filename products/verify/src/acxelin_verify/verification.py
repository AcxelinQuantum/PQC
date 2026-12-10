"""Read-only TLS and credential observations."""

import datetime as dt
import ipaddress
import socket
import tempfile
from concurrent.futures import Future
from dataclasses import dataclass
from pathlib import Path
from threading import Thread

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.x509 import ocsp
from cryptography.x509.verification import Criticality, ExtensionPolicy, PolicyBuilder, Store, VerificationError

from acxelin_core import openssl, tls
from acxelin_core.mcp_support import untrusted, verdict
from acxelin_core.pki import CAError, algorithm_of, general_names
from acxelin_core.pki.ocsp import check as check_ocsp

HYBRID = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
CLASSICAL = ("X25519", "secp256r1", "secp384r1", "X448", "secp521r1")
GROUPS = HYBRID + ("MLKEM1024",) + CLASSICAL
PQC_KEYS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
PQC_SIGNATURES = ("2.16.840.1.101.3.4.3.17", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.19")
CIPHERS = "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256"


@dataclass(frozen=True)
class Policy:
    groups: tuple = ()
    keys: tuple = ()
    schemes: tuple = ()
    forbid_classical: bool = False
    cipher: str | None = None
    issuer_signatures: tuple = ()


POLICIES = {
    "observe": Policy(),
    "transition": Policy(groups=HYBRID),
    "strict": Policy(HYBRID, PQC_KEYS, ("mldsa44", "mldsa65", "mldsa87"), True, issuer_signatures=PQC_SIGNATURES),
    "cnsa2": Policy(("MLKEM1024",), ("ML-DSA-87",), ("mldsa87",), True, "TLS_AES_256_GCM_SHA384", PQC_SIGNATURES[-1:]),
}
POLICY_REVISION = 1
NAMES = {"MLKEM1024": "MLKEM1024 (ML-KEM-1024)"}


def describe(policy):
    """One line an assistant can choose a policy by, made from the policy's own fields."""
    if not policy.groups:
        return "Reports what the endpoint negotiates; requires nothing."
    parts = ["key exchange " + " or ".join(NAMES.get(g, g) for g in policy.groups)]
    if policy.keys:
        parts.append("certificate key " + " or ".join(policy.keys))
    if policy.cipher:
        parts.append("cipher " + policy.cipher)
    parts.append("refuses a classical-only client" if policy.forbid_classical else
                 "classical certificates and classical-only clients allowed")
    return "Requires " + "; ".join(parts) + "."

DESCRIPTIONS = {name: describe(policy) for name, policy in POLICIES.items()}


@dataclass(frozen=True)
class Credential:
    cert: Path
    ca: Path
    purpose: str
    identity: str | None = None
    key: Path | None = None


@dataclass(frozen=True)
class Endpoint:
    host: str
    port: int
    server_name: str
    ca: Path | None = None
    require_revocation: bool = False
    client: Credential | None = None
    addresses: tuple = ()


def check(name, status, reason, **details):
    return {"check": name, "verdict": status, "reason": reason, **details}


def finish(policy, checks, **details):
    needed = {c["verdict"] for c in checks if c["verdict"] != "NOT_APPLICABLE"}
    result = ("FAIL" if "FAIL" in needed else "INCONCLUSIVE" if needed - {"PASS"} else
              "PASS" if needed else "NOT_APPLICABLE")
    message = {"FAIL": "An observed result violates the policy.", "PASS": "All applicable checks passed.",
               "INCONCLUSIVE": "Evidence for one or more checks is incomplete.",
               "NOT_APPLICABLE": "The policy has no applicable check."}[result]
    return verdict(result, message, version=1, policy=policy, policy_revision=POLICY_REVISION,
                   time=dt.datetime.now(dt.timezone.utc).isoformat(), checks=checks, **details)


def key_name(cert):
    try:
        return algorithm_of(cert.public_key()) or cert.public_key_algorithm_oid.dotted_string
    except (ValueError, UnsupportedAlgorithm):
        return cert.public_key_algorithm_oid.dotted_string


def certificates(chain):
    return [{"subject": untrusted(c.subject.rfc4514_string(), "certificate"),
             "issuer": untrusted(c.issuer.rfc4514_string(), "certificate"),
             "key": key_name(c), "issuer_signature_oid": c.signature_algorithm_oid.dotted_string,
             "expires": c.not_valid_after_utc.isoformat()} for c in chain[:12]]


KEY_NAMES = {"1.2.840.10045.2.1": "ECDSA (EC public key)", "1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.10": "RSA-PSS",
             "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448"}


def cert_profile(chain, policy):
    if not chain:
        return check("certificate_profile", "INCONCLUSIVE", "No verified certificate profile was available.")
    known = {"1.2.840.10045.2.1", "1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10", "1.3.101.112", "1.3.101.113", *PQC_KEYS}
    key = key_name(chain[0])
    if key not in known:
        return check("certificate_profile", "UNSUPPORTED", "The leaf certificate algorithm or composite profile is unsupported.", key=key)
    ok = not policy.keys or key in policy.keys
    return check("certificate_profile", "PASS" if ok else "FAIL", "Compared the leaf public key to the policy.", key=key,
                 key_name=KEY_NAMES.get(key, key))


def issuer_profile(chain, policy):
    if not policy.issuer_signatures:
        return check("issuer_signatures", "NOT_APPLICABLE", "This policy does not restrict certificate issuer signatures.")
    signatures = [cert.signature_algorithm_oid.dotted_string for cert in chain[:-1]]
    if not signatures:
        return check("issuer_signatures", "INCONCLUSIVE", "No issuer signature below the trust anchor was available.")
    ok = all(signature in policy.issuer_signatures for signature in signatures)
    names = [getattr(cert.signature_algorithm_oid, "_name", None) or cert.signature_algorithm_oid.dotted_string for cert in chain[:-1]]
    return check("issuer_signatures", "PASS" if ok else "FAIL", "Compared verified issuer signatures below the trust anchor to the policy.",
                 signatures=names)


NAT64 = ipaddress.IPv6Network("64:ff9b::/96")
NON_GLOBAL_V6 = (ipaddress.IPv6Network("64:ff9b:1::/48"), ipaddress.IPv6Network("::/96"))


def global_address(address):
    ip = ipaddress.ip_address(address)
    if ip in NAT64:
        return ipaddress.IPv4Address(ip.packed[-4:]).is_global
    return ip.is_global and not any(ip in network for network in NON_GLOBAL_V6)


def routes(target):
    if target.addresses:  # the operator's pinned addresses are the authority: no DNS, so lab or internal names work too
        out = []
        for raw in target.addresses:
            ip = ipaddress.ip_address(raw)
            out.append((socket.AF_INET6 if ip.version == 6 else socket.AF_INET, socket.SOCK_STREAM, 0, (str(ip), target.port)))
        return out
    lookup = Future()

    def resolve_name():
        try:
            lookup.set_result(socket.getaddrinfo(target.host, target.port, type=socket.SOCK_STREAM))
        except Exception as error:
            lookup.set_exception(error)

    Thread(target=resolve_name, daemon=True).start()
    options = lookup.result(timeout=4)
    seen, out = set(), []
    for family, kind, proto, _, address in options:
        if address[0] in seen or not global_address(address[0]):
            continue
        seen.add(address[0])
        out.append((family, kind, proto, address))
    if not out:
        raise ValueError("Endpoint did not resolve to an allowed address.")
    return out


def resolve(target):
    return routes(target)[0]


def attempt(target, route, ca, groups, schemes=(), cipher=None):
    family, kind, proto, address = route
    client = target.client
    context = openssl.Context(False, ":".join(groups), ":".join(schemes) or None, cipher or CIPHERS,
                              cert=client.cert if client else None, key=client.key if client else None, ca=ca)
    try:
        context.request_staple = target.require_revocation
        with socket.socket(family, kind, proto) as raw:
            raw.settimeout(4)
            raw.connect(address)
            with context.wrap(raw, target.server_name, timeout=4) as conn:
                chain = conn.peer_chain()
                if not chain:
                    raise openssl.TLSError("No verified peer chain")
                return {"version": conn.version, "cipher": conn.cipher, "group": conn.group, "signature": conn.peer_signature,
                        "chain": chain, "staple": conn.staple if target.require_revocation else None}
    finally:
        context.close()


def probe(target, route, ca, groups, schemes=(), cipher=None):
    try:
        return attempt(target, route, ca, groups, schemes, cipher), None
    except openssl.CertificateRejected as error:
        return None, check("trust", "FAIL", "OpenSSL rejected the peer chain or identity.", verify_code=error.code)
    except openssl.OpenSSLUnavailable:
        return None, check("tls", "UNSUPPORTED", "OpenSSL 3.5 or newer is required.")
    except openssl.TLSError as error:
        alert = refusal(error)[1]
        return None, check("tls", "INCONCLUSIVE", "The ordinary handshake did not complete; the cause is unconfirmed.", **(
            {"alert": alert} if alert else {}))
    except (OSError, ValueError):
        return None, check("tls", "INCONCLUSIVE", "The ordinary handshake did not complete; the cause is unconfirmed.")


ALERTS = ("handshake failure", "insufficient security", "certificate required", "bad certificate", "unsupported certificate",
          "certificate revoked", "certificate expired", "certificate unknown", "unknown ca", "access denied", "decrypt error",
          "illegal parameter", "missing extension")


def refusal(error):
    text = str(error)
    return next((("REFUSED", alert) for alert in ALERTS if "alert " + alert in text), ("UNKNOWN", None))


REFUSING = {400, 401, 403, 421, 495, 496}


def answer(conn, host, settle):
    """With `host`, one HEAD request: servers such as nginx check client certificates in HTTP, after the handshake."""
    if host:
        try:
            ipaddress.IPv6Address(host)
        except ipaddress.AddressValueError:
            pass
        else:
            host = f"[{host}]"
        conn.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: acxelin-qverify\r\nConnection: close\r\n\r\n".encode("ascii"))
    try:
        data = conn.recv(4096, timeout=settle or 4) if host or settle else None
    except openssl.TLSError as error:
        return ("ACCEPTED", None) if "timed out" in str(error) and not host else refusal(error)
    if data is None:
        return "ACCEPTED", None
    if not host:
        return ("UNKNOWN", None) if data == b"" else ("ACCEPTED", None)
    status = data.split(b"\r\n", 1)[0].split(b" ")
    if len(status) < 2 or not status[0].startswith(b"HTTP/") or not status[1].isdigit():
        return "UNKNOWN", None
    code = int(status[1])
    return ("REFUSED", f"http {code}") if code in REFUSING else ("ACCEPTED", None)


def outcome(target, route, ca, groups, schemes=None, cert=None, key=None, settle=0.0, http=None):
    """One ordinary handshake, then `settle` seconds for a TLS 1.3 server's post-handshake verdict on the client certificate.
    REFUSED needs a named TLS alert, or with `http` a refusing HTTP status; silence, resets and timeouts stay UNKNOWN."""
    family, kind, proto, address = route
    context = openssl.Context(False, ":".join(groups), schemes, CIPHERS, cert=cert, key=key, ca=ca)
    try:
        with socket.socket(family, kind, proto) as raw:
            raw.settimeout(4)
            raw.connect(address)
            with context.wrap(raw, target.server_name, timeout=4) as conn:
                return answer(conn, http, settle)
    except openssl.CertificateRejected:
        return "UNKNOWN", None
    except openssl.TLSError as error:
        return refusal(error)
    except OSError:
        return "UNKNOWN", None
    finally:
        context.close()


def revocation(result, required):
    if not required:
        return check("revocation", "NOT_APPLICABLE", "The policy does not require a fresh staple.")
    chain, staple = result["chain"], result["staple"]
    if staple and len(chain) > 1:
        try:
            status = check_ocsp(staple, chain[0], chain[1])
            if status in (ocsp.OCSPCertStatus.GOOD, ocsp.OCSPCertStatus.REVOKED):
                return check("revocation", "PASS" if status == ocsp.OCSPCertStatus.GOOD else "FAIL",
                             "An issuer-signed fresh leaf staple reported " + status.name.lower() + ".")
        except (CAError, UnsupportedAlgorithm, ValueError):
            pass
    return check("revocation", "INCONCLUSIVE", "A fresh, verifiable issuer-signed leaf staple was unavailable.")


def endpoint_report(target, policy_id):
    policy = POLICIES[policy_id]
    try:
        candidates = routes(target)
    except TimeoutError:
        return finish(policy_id, [check("tls", "INCONCLUSIVE", "Looking up the configured endpoint took too long.")])
    except (ValueError, OSError):
        return finish(policy_id, [check("tls", "INCONCLUSIVE", "The configured endpoint did not resolve to an allowed address.")])
    route = candidates[0]
    meta = {"address": route[3][0], "server_name": target.server_name, "port": target.port}
    with tempfile.TemporaryDirectory(prefix="qverify-trust-") as temp:
        try:
            ca = target.ca or tls.public_roots(Path(temp) / "roots.pem")
        except (OSError, openssl.TLSError, ValueError):
            return finish(policy_id, [check("trust", "INCONCLUSIVE", "Configured trust anchors are unavailable.")], **meta)
        client = target.client
        if target.ca or client:  # an operator's file that cannot be loaded is not a handshake that failed
            try:
                openssl.Context(False, GROUPS[0], cert=client and client.cert, key=client and client.key, ca=ca).close()
            except openssl.OpenSSLUnavailable:
                return finish(policy_id, [check("tls", "UNSUPPORTED", "OpenSSL 3.5 or newer is required.")], **meta)
            except (openssl.TLSError, OSError, ValueError):
                return finish(policy_id, [check("trust", "INCONCLUSIVE",
                                                "The configured trust anchors or client credential could not be loaded.")], **meta)
        preferred = policy.groups + tuple(g for g in GROUPS if g not in policy.groups)
        baseline = problem = None
        for candidate in candidates:
            route = candidate
            meta = {"address": route[3][0], "server_name": target.server_name, "port": target.port}
            baseline, problem = probe(target, route, ca, preferred)
            if baseline or problem["check"] != "tls" or problem["verdict"] == "UNSUPPORTED" or problem.get("alert"):
                break
        if not baseline:
            return finish(policy_id, [problem], **meta)
        checks = [check("tls", "PASS", "An ordinary TLS 1.3 handshake completed."),
                  check("trust", "PASS", "OpenSSL verified the server chain and identity.")]
        if policy.groups:
            selected, _ = probe(target, route, ca, policy.groups)
            good = selected and selected["group"] and selected["group"].lower() in {g.lower() for g in policy.groups}
            if good:
                checks.append(check("group", "PASS", "The required group offer succeeded.", group=selected["group"]))
            elif baseline["group"] and baseline["group"].lower() not in {g.lower() for g in policy.groups}:
                checks.append(check("group", "FAIL", "The server negotiated a group outside the policy and did not complete a handshake "
                                    "when offered only the groups the policy requires.",
                                    required=list(policy.groups), negotiated=baseline["group"]))
            else:
                checks.append(check("group", "INCONCLUSIVE", "The restricted policy offer did not verify."))
        else:
            checks.append(check("group", "NOT_APPLICABLE", "This policy observes the baseline group."))
        classical, problem = probe(target, route, ca, CLASSICAL)
        if classical:
            checks.append(check("classical_exposure", "FAIL" if policy.forbid_classical else "PASS",
                                "A trusted connection completed with the finite classical-only offer.", accepted=True,
                                group=classical["group"]))
        else:
            alert = problem.get("alert")
            if alert:
                checks.append(check("classical_exposure", "PASS" if policy.forbid_classical else "NOT_APPLICABLE",
                                    "The server refused the classical-only offer with a TLS alert after a working baseline.",
                                    accepted=False, alert=alert))
            else:
                checks.append(check("classical_exposure", "INCONCLUSIVE" if policy.forbid_classical else "NOT_APPLICABLE",
                                    "The classical-only offer did not complete. Refusal was not attributable.", accepted=None))
        signature = baseline["signature"]
        checks.append(check("signature", "INCONCLUSIVE" if not signature else "FAIL" if
                            policy.schemes and signature.lower() not in policy.schemes else "PASS",
                            "Compared the verified handshake signature against the policy.", scheme=signature))
        if policy.cipher:
            checks.append(check("cipher", "PASS" if baseline["cipher"] == policy.cipher else "FAIL",
                                "Compared the baseline TLS cipher against the policy.",
                                cipher=baseline["cipher"], required=policy.cipher))
        checks.extend([cert_profile(baseline["chain"], policy), issuer_profile(baseline["chain"], policy),
                       revocation(baseline, target.require_revocation)])
        evidence = {k: baseline[k] for k in ("version", "cipher", "group", "signature")}
        return finish(policy_id, checks, tls=evidence, chain=certificates(baseline["chain"]), **meta)


def credential_report(bundle, policy_id):
    policy = POLICIES[policy_id]
    try:
        cert, *intermediates = x509.load_pem_x509_certificates(bundle.cert.read_bytes())
        anchors = x509.load_pem_x509_certificates(bundle.ca.read_bytes())
    except (OSError, ValueError, UnsupportedAlgorithm):
        return finish(policy_id, [check("trust", "INCONCLUSIVE", "The configured certificate or trust bundle could not be read.")])
    checks = [cert_profile([cert], policy)]
    try:
        builder = PolicyBuilder().store(Store(anchors)).max_chain_depth(8)
        if bundle.purpose == "server":
            identity, = general_names([bundle.identity])
            chain = builder.build_server_verifier(identity).verify(cert, intermediates)
        else:
            # RFC 5280 client certificates may name their holder in the subject alone; only the SAN requirement is relaxed
            ee = ExtensionPolicy.webpki_defaults_ee().may_be_present(x509.SubjectAlternativeName, Criticality.AGNOSTIC, None)
            chain = builder.extension_policies(ca_policy=ExtensionPolicy.webpki_defaults_ca(), ee_policy=ee).build_client_verifier().verify(
                cert, intermediates).chain
        checks.append(check("trust", "PASS", "The local chain and requested purpose verified."))
        checks.append(issuer_profile(chain, policy))
    except (UnsupportedAlgorithm, NotImplementedError):
        checks.append(check("trust", "UNSUPPORTED", "The local verifier does not support the certificate profile."))
        chain = [cert]
    except (VerificationError, CAError, ValueError):
        state = "UNSUPPORTED" if checks[0]["verdict"] == "UNSUPPORTED" else "FAIL"
        checks.append(check("trust", state, "The local verifier could not validate the chain, purpose or identity."))
        chain = [cert]
    if bundle.key:
        try:
            key = serialization.load_pem_private_key(bundle.key.read_bytes(), password=None)
            match = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) == cert.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            checks.append(check("key_match", "PASS" if match else "FAIL", "Compared certificate and private key public material."))
        except (OSError, TypeError, ValueError, UnsupportedAlgorithm):
            checks.append(check("key_match", "INCONCLUSIVE", "The configured key is unavailable or requires an unsupported unlock method."))
    else:
        checks.append(check("key_match", "NOT_APPLICABLE", "No private key was configured."))
    return finish(policy_id, checks, chain=certificates(chain))
