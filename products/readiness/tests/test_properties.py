"""Algorithm names Java reads from the project's own properties or Spring YAML files: resolved only from a file inside the scan."""
import json

from acxelin_readiness import pipeline

JAVA = """import java.util.Properties;
import java.security.MessageDigest;
class A {{
  byte[] f(Properties p, byte[] d) throws Exception {{
    {body}
  }}
}}
"""


def found(root):
    return [s for s in pipeline.run(root, "p").detections if s.verdict == "accepted" and s.detector == "properties"]


def project(tmp_path, body, files):
    (tmp_path / "A.java").write_text(JAVA.format(body=body), encoding="utf-8")
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text, encoding="utf-8")
    return tmp_path


def test_a_key_set_in_a_properties_file_is_resolved_at_the_use_with_the_file_line_as_evidence(tmp_path):
    project(tmp_path, 'String alg = p.getProperty("hash.alg");\n    return MessageDigest.getInstance(alg).digest(d);',
            {"src/main/resources/app.properties": "# settings\nhash.alg = MD5\n"})
    [s] = found(tmp_path)
    assert (s.algo, s.file, s.line, s.evidence) == ("MD5", "A.java", 6, "property")
    assert s.params["property"] == "hash.alg" and s.params["defined_at"] == "src/main/resources/app.properties:2"
    assert "src/main/resources/app.properties:2" in s.snippet and "getInstance(alg)" in s.snippet


def test_an_inline_read_with_a_default_reports_the_configured_value(tmp_path):
    project(tmp_path, 'return MessageDigest.getInstance(System.getProperty("digest", "SHA-512")).digest(d);', {"app.properties": "digest: SHA-1\n"})
    assert [s.algo for s in found(tmp_path)] == ["SHA-1"]


def test_spring_value_resolves_against_application_yml(tmp_path):
    (tmp_path / "T.java").write_text('class T {\n  @Value("${tokens.cipher:AES/GCM/NoPadding}")\n  private String name;\n'
                                     '  Object c() throws Exception { return javax.crypto.Cipher.getInstance(name); }\n}\n', encoding="utf-8")
    (tmp_path / "application.yml").write_text("tokens:\n  # the old one\n  cipher: 'DESede/CBC/PKCS5Padding'\n  ttl: 5\nother:\n  cipher: AES\n", encoding="utf-8")
    [s] = found(tmp_path)
    assert (s.algo, s.file, s.line, s.params["defined_at"]) == ("3DES", "T.java", 4, "application.yml:3")


def test_a_weak_default_beside_a_configured_value_on_one_line_is_still_reported(tmp_path):
    (tmp_path / "C.java").write_text('class C {\n  Object f(java.util.Properties p) throws Exception {\n'
                                     '    return javax.crypto.Cipher.getInstance(p.getProperty("box.cipher", "AES/ECB/PKCS5Padding"));\n  }\n}\n', encoding="utf-8")
    alone = {a.variant: a.tier for a in pipeline.run(tmp_path, "p").assets}
    (tmp_path / "app.properties").write_text("box.cipher=AES/GCM/NoPadding\n", encoding="utf-8")
    both = {a.variant: a.tier for a in pipeline.run(tmp_path, "p").assets}
    assert "AES-GCM" in both and both["AES-ECB"] == alone["AES-ECB"]


def test_a_key_no_file_sets_is_not_guessed(tmp_path):
    project(tmp_path, 'return MessageDigest.getInstance(p.getProperty("hash.missing")).digest(d);', {"app.properties": "hash.other=MD5\n"})
    assert found(tmp_path) == []


def test_a_value_never_passed_to_a_crypto_api_is_not_reported(tmp_path):
    project(tmp_path, 'System.out.println(p.getProperty("hash.alg"));\n    return d;', {"app.properties": "hash.alg=MD5\n"})
    assert found(tmp_path) == []


def test_the_properties_file_the_code_loads_wins_over_another_that_sets_the_same_key(tmp_path):
    project(tmp_path, 'p.load(A.class.getResourceAsStream("crypto.properties"));\n    return MessageDigest.getInstance(p.getProperty("h")).digest(d);',
            {"conf/crypto.properties": "h=SHA-512\n", "conf/other.properties": "h=MD5\n"})
    assert [s.algo for s in found(tmp_path)] == ["SHA-512"]


def test_every_value_is_reported_when_several_files_set_the_key(tmp_path):
    project(tmp_path, 'return MessageDigest.getInstance(p.getProperty("h")).digest(d);', {"dev.properties": "h=MD5\n", "prod.properties": "h=SHA-512\n"})
    assert sorted(s.algo for s in found(tmp_path)) == ["MD5", "SHA-512"]


def test_a_properties_file_outside_the_scanned_folder_is_never_read(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (tmp_path / "outside.properties").write_text("h=MD5\n", encoding="utf-8")
    project(root, 'p.load(new java.io.FileInputStream("../outside.properties"));\n    return MessageDigest.getInstance(p.getProperty("h")).digest(d);', {})
    (root / "linked.properties").symlink_to(tmp_path / "outside.properties")
    assert found(root) == []


def test_a_value_that_names_no_algorithm_never_reaches_the_report(tmp_path):
    project(tmp_path, 'return MessageDigest.getInstance(p.getProperty("db.password")).digest(d);', {"app.properties": "db.password=hunter2-Secret\n"})
    r = pipeline.run(tmp_path, "p")
    assert "hunter2" not in json.dumps([vars(s) for s in r.detections], default=str)


def test_the_labelled_cases_resolve(tmp_path):
    from pathlib import Path
    corpus = Path(__file__).resolve().parents[1] / "bench" / "corpus" / "javacfg"
    got = {(s.file, s.algo) for s in found(corpus)}
    assert got == {("LegacyDigest.java", "MD5"), ("CurrentDigest.java", "SHA-512"), ("TokenCrypto.java", "3DES"), ("ArchiveCipher.java", "AES")}
