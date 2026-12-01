"""What the VPN's own key agreement may negotiate: post-quantum key exchange, ML-DSA certificates and TLS 1.3 only. CNSA 2.0
comes first, so two 2.0 gateways agree ML-KEM-1024, ML-DSA-87 and AES-256; a 1.x gateway still agrees a hybrid ML-KEM group.
A site whose peers all use a CNSA 2.0 profile admits CNSA 2.0 alone (CNSA2)."""
from acxelin_core.tls import Policy

from . import CNSA2_PROFILES

POLICY = Policy("acxelin-vpn", "MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768:SecP256r1MLKEM768", "mldsa87:mldsa65:mldsa44",
                "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256")
CNSA2 = Policy("acxelin-vpn-cnsa2", "MLKEM1024", "mldsa87", "TLS_AES_256_GCM_SHA384", "ML-DSA-87")


def policy_for(site):
    return CNSA2 if site.peers and all(p.profile in CNSA2_PROFILES for p in site.peers) else POLICY
