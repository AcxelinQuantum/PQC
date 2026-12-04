"""Shared by Acxelin QCertificate's tests: the skip reason without OpenSSL 3.5, and a post-quantum client context."""
from acxelin_core import openssl, tls
from acxelin_core.pki.est import PROFILE

REASON = openssl.available()  # why the tests that need OpenSSL 3.5 are skipped, when they are


def client_context(ca=None, cert=None, key=None, key_passphrase=None):
    return tls.client_context(PROFILE, ca, cert, key, key_passphrase)
