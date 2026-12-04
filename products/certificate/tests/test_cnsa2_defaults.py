"""CNSA 2.0 first: new keys default to ML-DSA-87, and fingerprints shown to people are SHA-384."""
import inspect

from acxelin_certificate import acme, commands
from acxelin_certificate.cli import parser


def test_new_keys_default_to_ml_dsa_87_and_fingerprints_are_sha_384():
    p = parser()
    assert p.parse_args(["issue", "server", "web.example"]).algorithm == "ML-DSA-87"
    assert p.parse_args(["csr", "web.example"]).algorithm == "ML-DSA-87"
    assert inspect.signature(acme.make_csr).parameters["algorithm"].default == "ML-DSA-87"
    sources = inspect.getsource(commands)
    assert "ML-DSA-65" not in sources and "SHA-256 fingerprint" not in sources
