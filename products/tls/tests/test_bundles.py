"""`acxelin-qguard bundle`: a common service behind the post-quantum edge as a Docker Compose project, with the certificate the
customer gives it (QGuard 3.0 has no certificate authority of its own: QCertificate or any ML-DSA CA issues it)."""
import os
import tempfile
import unittest
from pathlib import Path

from acxelin_core.pki import CA, CAError

from acxelin_tls.bundles import SERVICES, create
from acxelin_tls.edge import load_config


class BundleTest(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.d = Path(self._d.name)
        self.ca = CA.init(self.d / "corp", "Corp Root")
        self.ca.crl(7)

    def tearDown(self):
        self._d.cleanup()

    def cert(self, host, name="svc", passphrase=None):
        out, _ = self.ca.issue(host, "server", out=self.d / name, passphrase=passphrase)
        return out / "chain.pem", out / "key.pem"

    def test_every_service_generates_a_valid_edge_with_the_given_certificate(self):
        for name in SERVICES:
            chain, key = self.cert(f"{name}.example.com", name)
            out = create(name, self.d / f"{name}-pqc", f"{name}.example.com", chain, key, policy="transition")
            routes, metrics = load_config(out / "edge.toml")
            self.assertEqual((routes[0].target, routes[0].policy, metrics), (f"{name}:{SERVICES[name]['port']}", "transition", "0.0.0.0:9100"))
            self.assertEqual((out / "edge" / "chain.pem").read_bytes(), chain.read_bytes())
            self.assertEqual((out / "edge" / "key.pem").read_bytes(), key.read_bytes())
            if os.name != "nt":
                self.assertEqual(os.stat(out / "edge" / "key.pem").st_mode & 0o077, 0, "the key copy is owner-only")
            compose = (out / "docker-compose.yml").read_text()
            self.assertIn(f'ports: ["{SERVICES[name]["public"]}:{SERVICES[name]["public"]}"]', compose)
            self.assertEqual(compose.count("ports:"), 1, "only the edge may publish a port")
            self.assertFalse(list(out.rglob("ca.key*")), "no certificate authority is made or shipped")
            readme = (out / "README.txt").read_text()
            self.assertIn("acxelin-qguard connect", readme)
            self.assertIn("acxelin-qcertificate", readme, "renewal is QCertificate's")
            image = next(line.split("image: ", 1)[1] for line in compose.splitlines() if "acxelin-qguard" in line)
            self.assertIn(f"docker build -f products/tls/deploy/Dockerfile -t {image} .", readme, "the image isn't published, so the bundle says how to build it")
            self.assertFalse([w for w in ("readiness", "vpn") if w in readme.lower()])
        chain, key = self.cert("again.example.com", "again")
        with self.assertRaises(CAError):
            create("nginx", self.d / "nginx-pqc", "again.example.com", chain, key)

    def test_a_certificate_for_another_name_is_refused_and_leaves_nothing_behind(self):
        chain, key = self.cert("other.example.com")
        with self.assertRaisesRegex(CAError, "web.example.com"):
            create("nginx", self.d / "web", "web.example.com", chain, key)
        self.assertFalse((self.d / "web").exists())

    def test_mutual_tls_needs_the_client_authority_and_its_revocation_list(self):
        chain, key = self.cert("broker.corp")
        with self.assertRaisesRegex(CAError, "crl"):
            create("mqtt", self.d / "mqtt", "broker.corp", chain, key, require_client_cert=True, client_ca=self.ca.anchor)
        out = create("mqtt", self.d / "mqtt", "broker.corp", chain, key, require_client_cert=True, client_ca=self.ca.anchor, crl=self.ca.root / "crl.pem")
        r = load_config(out / "edge.toml")[0][0]
        self.assertTrue(r.require_client_cert)
        self.assertEqual(((out / "pki" / "ca.crt").read_bytes(), (out / "pki" / "crl.pem").read_bytes()),
                         (self.ca.anchor.read_bytes(), (self.ca.root / "crl.pem").read_bytes()))
        self.assertTrue(Path(r.crl).parts[-2:] == ("pki", "crl.pem"), r.crl)
        self.assertIn("mosquitto_passwd", (out / "README.txt").read_text())

    def test_an_encrypted_key_is_refused_in_words(self):
        chain, key = self.cert("web.corp", passphrase=b"pw")
        with self.assertRaisesRegex(CAError, "encrypted"):
            create("nginx", self.d / "web", "web.corp", chain, key)
        self.assertFalse((self.d / "web").exists())

    def test_a_folder_with_other_files_is_never_written_over(self):
        chain, key = self.cert("web.corp")
        out = self.d / "app"
        out.mkdir()
        (out / "README.txt").write_text("ours")
        with self.assertRaisesRegex(CAError, "already has README.txt"):
            create("nginx", out, "web.corp", chain, key)
        self.assertEqual((out / "README.txt").read_text(), "ours")
        self.assertEqual(sorted(p.name for p in out.iterdir()), ["README.txt"])


def test_mutual_tls_on_an_intermediate_ca_trusts_the_root_given(tmp_path):
    root = CA.init(tmp_path / "root", "Corp Root")
    issuing = CA.init(tmp_path / "int", "Corp Issuing", parent=root)
    issuing.crl(7)
    out_cert, _ = issuing.issue("web.corp", "server", out=tmp_path / "web")
    out = create("nginx", tmp_path / "b", "web.corp", out_cert / "chain.pem", out_cert / "key.pem", require_client_cert=True,
                 client_ca=tmp_path / "int" / "root.crt", crl=tmp_path / "int" / "crl.pem")
    assert 'ca = "/pki/ca.crt"' in (out / "edge.toml").read_text()
    assert (out / "pki" / "ca.crt").read_bytes() == (tmp_path / "int" / "root.crt").read_bytes()


def test_a_bundle_never_changes_the_files_it_is_given(tmp_path):
    ca = CA.init(tmp_path / "corp", "Corp Root")
    ca.crl(days=3)
    out_cert, _ = ca.issue("web.corp", "server", out=tmp_path / "web")
    before = {p: p.read_bytes() for p in (tmp_path / "corp").rglob("*") if p.is_file()} | {p: p.read_bytes() for p in out_cert.iterdir()}
    create("nginx", tmp_path / "b", "web.corp", out_cert / "chain.pem", out_cert / "key.pem", require_client_cert=True,
           client_ca=ca.anchor, crl=tmp_path / "corp" / "crl.pem")
    assert before == {p: p.read_bytes() for p in before}
