"""ETSI GS QKD 014 V1.1.1 (2019-02), driven the way the standard's SAE client does it: plain HTTPS with the SAE's client
certificate, each method of clause 5 by GET and by POST where the standard allows both, every response checked against the data
formats of clause 6, and the error statuses 400, 401 and 503 with the Error format's JSON body. What this cannot show is a
vendor's own client: Juniper, Fortinet and Palo Alto have not been tried on their hardware (manual, section 9)."""
import base64
import http.client
import json
import re
import ssl
import time
import unittest
import uuid

from acxelin_vpn import kme
from support_vpn import REASON
from test_kme import KMETest

UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
STATUS = {"source_KME_ID": str, "target_KME_ID": str, "master_SAE_ID": str, "slave_SAE_ID": str, "key_size": int,
          "stored_key_count": int, "max_key_count": int, "max_key_per_request": int, "max_key_size": int, "min_key_size": int,
          "max_SAE_ID_count": int}


@unittest.skipIf(REASON, REASON)
class ConformanceTest(unittest.TestCase):
    setUp, server = KMETest.setUp, KMETest.server

    def sae(self, server, sae, method, path, body=None, tls13=True):
        """One request as an SAE sends it (clause 5): https, its own client certificate, JSON in and out."""
        ctx = ssl.create_default_context(cafile=str(self.fw / "ca.pem"))
        if not tls13:
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(str(self.fw / f"{sae}.pem"), str(self.fw / f"{sae}.key"))
        c = http.client.HTTPSConnection("localhost", server.https.server_address[1], context=ctx, timeout=10)
        try:
            headers = {"Accept": "application/json"} | ({"Content-Type": "application/json"} if body is not None else {})
            c.request(method, path, body=None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode()), headers=headers)
            r = c.getresponse()
            self.assertEqual(r.getheader("Content-Type"), "application/json")
            return r.status, json.loads(r.read())
        finally:
            c.close()

    def keys(self, container, nbytes):
        """Key container (6.3): keys, each a UUID key_ID and a Base64 key of the size asked for."""
        self.assertIsInstance(container["keys"], list)
        for k in container["keys"]:
            self.assertRegex(k["key_ID"], UUID)
            self.assertEqual(uuid.UUID(k["key_ID"]).version, 4)
            self.assertEqual(len(base64.b64decode(k["key"], validate=True)), nbytes)
        return container["keys"]

    def error(self, reply, status):
        """Error (6.5): a JSON object with a message string, and details only as an array of objects."""
        got, body = reply
        self.assertEqual(got, status, body)
        self.assertIsInstance(body["message"], str)
        self.assertTrue(set(body) <= {"message", "details"}, body)
        if "details" in body:
            self.assertTrue(isinstance(body["details"], list) and all(isinstance(d, dict) for d in body["details"]))

    def test_get_status_returns_every_field_of_the_status_format(self):
        for tls13 in (True, False):
            status, s = self.sae(self.a, "fw-a", "GET", "/api/v1/keys/fw-b/status", tls13=tls13)
            self.assertEqual(status, 200)
            self.assertTrue(set(STATUS) <= set(s), set(STATUS) - set(s))
            for k, kind in STATUS.items():
                self.assertIsInstance(s[k], kind, k)
            self.assertEqual((s["master_SAE_ID"], s["slave_SAE_ID"], s["key_size"]), ("fw-a", "fw-b", 256))
            self.assertTrue(s["min_key_size"] <= s["key_size"] <= s["max_key_size"] and s["stored_key_count"] > 0)

    def test_get_key_by_get_and_by_post_and_the_other_side_gets_it_by_get_and_by_post(self):
        _, s = self.sae(self.a, "fw-a", "GET", "/api/v1/keys/fw-b/status")
        status, default = self.sae(self.a, "fw-a", "GET", "/api/v1/keys/fw-b/enc_keys")
        self.assertEqual((status, len(self.keys(default, s["key_size"] // 8))), (200, 1), "number defaults to 1, size to key_size")
        status, by_get = self.sae(self.a, "fw-a", "GET", "/api/v1/keys/fw-b/enc_keys?number=2&size=512")
        self.assertEqual((status, len(self.keys(by_get, 64))), (200, 2))
        status, by_post = self.sae(self.a, "fw-a", "POST", "/api/v1/keys/fw-b/enc_keys",
                                   {"number": 3, "size": 128, "extension_optional": [{"vendor_hint": 1}]})
        self.assertEqual((status, len(self.keys(by_post, 16))), (200, 3), "an optional extension may be ignored")

        status, back = self.sae(self.b, "fw-b", "POST", "/api/v1/keys/fw-a/dec_keys",
                                {"key_IDs": [{"key_ID": k["key_ID"]} for k in by_post["keys"]]})
        self.assertEqual((status, self.keys(back, 16)), (200, by_post["keys"]))
        one = by_get["keys"][0]
        status, back = self.sae(self.b, "fw-b", "GET", f"/api/v1/keys/fw-a/dec_keys?key_ID={one['key_ID']}")
        self.assertEqual((status, back["keys"]), (200, [one]))
        status, back = self.sae(self.b, "fw-b", "GET", f"/api/v1/keys/fw-a/dec_keys?key_ID={default['keys'][0]['key_ID']}", tls13=False)
        self.assertEqual((status, back["keys"]), (200, default["keys"]))

    def test_a_bad_request_is_400_with_an_error_body(self):
        cases = [("GET", "/api/v1/keys/fw-b/enc_keys?number=0", None), ("GET", "/api/v1/keys/fw-b/enc_keys?number=two", None),
                 ("GET", "/api/v1/keys/fw-b/enc_keys?size=100", None), ("POST", "/api/v1/keys/fw-b/enc_keys", {"number": 999}),
                 ("POST", "/api/v1/keys/fw-b/enc_keys", {"size": 12}), ("POST", "/api/v1/keys/fw-b/enc_keys", b"{not json"),
                 ("POST", "/api/v1/keys/fw-b/enc_keys", {"additional_slave_SAE_IDs": ["fw-x"]}),
                 ("GET", "/api/v1/keys/nobody/status", None), ("GET", "/api/v1/keys/fw-a/dec_keys", None),
                 ("POST", "/api/v1/keys/fw-a/dec_keys", {"key_IDs": []}),
                 ("POST", "/api/v1/keys/fw-a/dec_keys", {"key_IDs": [{"key_ID": str(uuid.uuid4())}]})]
        for method, path, body in cases:
            with self.subTest(path=path, body=body):
                self.error(self.sae(self.a if "enc_keys" in path or "status" in path else self.b, "fw-a" if "enc" in path or "status" in path else "fw-b",
                                    method, path, body), 400)

    def test_a_mandatory_extension_it_cannot_honour_is_refused_not_ignored(self):
        reply = self.sae(self.a, "fw-a", "POST", "/api/v1/keys/fw-b/enc_keys", {"number": 1, "extension_mandatory": [{"route_type": "direct"}]})
        self.error(reply, 400)
        self.assertEqual(reply[1]["details"], [{"extension_mandatory_unsupported": ["route_type"]}])

    def test_an_sae_that_is_not_this_sites_is_401_with_an_error_body(self):
        for path in ("/api/v1/keys/fw-b/status", "/api/v1/keys/fw-b/enc_keys", "/api/v1/keys/fw-b/dec_keys?key_ID=" + str(uuid.uuid4())):
            with self.subTest(path=path):
                self.error(self.sae(self.a, "fw-x", "GET", path), 401)

    def test_no_key_material_yet_is_503_with_an_error_body(self):
        lonely = self.server("kme-a", ["fw-a"], [kme.KMEPeer("kme-b", ["fw-b"])])  # its peer never dials it
        self.addCleanup(lonely.shutdown)
        time.sleep(0.1)
        _, s = self.sae(lonely, "fw-a", "GET", "/api/v1/keys/fw-b/status")
        self.assertEqual(s["stored_key_count"], 0)
        self.error(self.sae(lonely, "fw-a", "GET", "/api/v1/keys/fw-b/enc_keys"), 503)
