"""QGuard 3.0 has no certificate authority of its own: QCertificate is its own product. Every `acxelin-qguard ca ...` of 2.x
is refused in one sentence that gives the same command under acxelin-qcertificate, and nothing is created."""
import pytest

from acxelin_tls import cli


@pytest.mark.parametrize("argv, instead", [
    (["ca", "init", "--name", "Root", "--dir", "pki"], 'acxelin-qcertificate init --name Root --dir pki'),
    (["ca", "issue", "server", "web.example", "--dir", "pki"], "acxelin-qcertificate issue server web.example --dir pki"),
    (["ca", "maintain", "--dir", "/var/lib/acxelin-tls/ca"], "acxelin-qcertificate maintain --dir /var/lib/acxelin-tls/ca"),
    (["ca"], "acxelin-qcertificate --help"),
])
def test_the_ca_commands_moved_to_qcertificate(argv, instead, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as e:
        cli.main(argv)
    err = capsys.readouterr().err
    assert e.value.code == 2 and instead in err and "QCertificate" in err and err.count("\n") == 1
    assert not list(tmp_path.iterdir()), "nothing is created"


def test_qguard_carries_no_certificate_authority_code():
    import importlib.util
    for gone in ("acxelin_tls.ca_commands", "acxelin_tls.acme", "acxelin_tls.acme_renew"):
        assert importlib.util.find_spec(gone) is None, gone
