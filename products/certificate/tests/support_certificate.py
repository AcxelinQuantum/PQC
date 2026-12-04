"""Shared by Acxelin QCertificate's tests: the skip reason without OpenSSL 3.5, and a post-quantum client context."""
from acxelin_core import openssl, tls
from acxelin_core.pki.est import PROFILE

REASON = openssl.available()  # why the tests that need OpenSSL 3.5 are skipped, when they are


def client_context(ca=None, cert=None, key=None, key_passphrase=None):
    return tls.client_context(PROFILE, ca, cert, key, key_passphrase)


def wait(check, seconds=5.0):
    """Poll `check` until it is true or `seconds` pass; its last answer."""
    import time
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return True
        time.sleep(0.05)
    return check()


def server_context(cert, key, ca=None, require_client_cert=False, key_passphrase=None):
    return tls.server_context(PROFILE, cert, key, ca, require_client_cert, key_passphrase)
