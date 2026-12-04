"""The QGuard console's "Your servers" page: one click lists every service on this computer with its key exchange and what to
do, one click upgrades the fixable ones in place, one click undoes it, and any other address (databases included) can be checked."""
import pytest

from acxelin_tls import console as tc
from acxelin_tls import upgrade


def call(app, method, path, body=None):
    return app.routes[(method, path)](body or {})


@pytest.fixture
def app(tmp_path, monkeypatch):
    found = [("127.0.0.1", 9443, "nginx"), ("127.0.0.1", 5432, "postgres"), ("127.0.0.1", 8080, "java"), ("127.0.0.1", 6379, "redis-server"),
             ("127.0.0.1", 3306, "mariadbd"), ("127.0.0.1", 8902, "acxelin-qguard")]
    groups = {9443: "x25519", 5432: None, 8080: "x25519", 6379: None, 3306: None, 8902: None}

    def check(host, port, name, starttls=None):
        if port == 5432 and starttls == "postgres":
            return "x25519"
        if port == 3306 and starttls == "mysql":
            return "X25519MLKEM768"
        return groups[port] if starttls is None else None
    monkeypatch.setattr(upgrade, "listening", lambda: found)
    monkeypatch.setattr(upgrade, "live_group", check)
    monkeypatch.setattr(upgrade, "is_admin", lambda: True)
    monkeypatch.setattr(upgrade.Path, "home", lambda: tmp_path)
    return tc.build(tmp_path)


def test_one_click_lists_every_service_with_what_to_do(app):
    status, out = call(app, "GET", "/api/upgrade/scan")
    rows = {r["port"]: r for r in out["rows"]}
    assert status == 200 and out["fixable"] == ["nginx", "postgresql"]
    assert rows[9443]["verdict"] == "fixable" and rows[9443]["server"] == "nginx"
    assert rows[5432]["group"] == "x25519" and rows[5432]["server"] == "postgresql", "PostgreSQL asks for TLS inside its protocol"
    assert rows[3306]["verdict"] == "post-quantum"
    assert rows[8080]["verdict"] == "needs-help" and rows[8080]["protect"] == {"target": "127.0.0.1:8080"}
    assert rows[6379]["verdict"] == "no-tls"
    assert 8902 not in rows, "the console itself is not a service to protect"


def test_what_was_upgraded_can_be_undone_from_the_page(app, tmp_path):
    assert call(app, "GET", "/api/upgrade/scan")[1]["undo"] == []
    store = tmp_path / ".acxelin-tls" / "upgrade-backups" / "haproxy"
    store.mkdir(parents=True)
    (store / "manifest.json").write_text("{}", encoding="utf-8")
    assert call(app, "GET", "/api/upgrade/scan")[1]["undo"] == ["haproxy"]


def test_one_click_upgrades_and_one_click_undoes(app, monkeypatch, tmp_path):
    done = []
    monkeypatch.setattr(upgrade, "apply_server", lambda name: done.append(("apply", name)) or f"{name}: changed")
    monkeypatch.setattr(upgrade, "rollback_server", lambda name: done.append(("undo", name)) or f"{name}: restored")
    assert call(app, "POST", "/api/upgrade/apply", {"server": "nginx"}) == (200, {"server": "nginx", "report": "nginx: changed"})
    assert call(app, "POST", "/api/upgrade/rollback", {"server": "nginx"})[0] == 200
    assert done == [("apply", "nginx"), ("undo", "nginx")]
    audit = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert '"upgrade"' in audit and '"nginx"' in audit


@pytest.mark.parametrize("body", [{}, {"server": "iis"}, {"server": ["nginx"]}, {"server": "../nginx"}])
def test_only_the_servers_qguard_can_fix_are_accepted(app, body):
    with pytest.raises(ValueError, match="nginx, apache, haproxy or postgresql"):
        call(app, "POST", "/api/upgrade/apply", body)


def test_without_administrator_rights_it_says_the_one_command_instead_of_failing(app, monkeypatch):
    monkeypatch.setattr(upgrade, "is_admin", lambda: False)
    monkeypatch.setattr(upgrade, "apply_server", lambda name: pytest.fail("must not try without the rights"))
    status, out = call(app, "POST", "/api/upgrade/apply", {"server": "postgresql"})
    assert status == 200 and out["needs_admin"] and "upgrade postgresql --apply" in out["command"]


def test_any_address_can_be_checked_databases_included(app):
    out = call(app, "POST", "/api/upgrade/check", {"address": "db.example:5432", "kind": "postgres"})[1]
    assert out["group"] == "x25519" and out["verdict"] == "classical" and out["kind"] == "postgres"
    out = call(app, "POST", "/api/upgrade/check", {"address": "127.0.0.1:3306", "kind": "mysql"})[1]
    assert out["group"] == "X25519MLKEM768" and out["verdict"] == "post-quantum"
    out = call(app, "POST", "/api/upgrade/check", {"address": "127.0.0.1:9443"})[1]
    assert out["verdict"] == "classical"


@pytest.mark.parametrize("body", [{"address": ""}, {"address": "x:notaport"}, {"address": "a b:443"}, {"address": "h:1", "kind": "smtp"},
                                  {"address": "h:70000"}])
def test_a_bad_address_or_kind_is_refused(app, body):
    with pytest.raises(ValueError):
        call(app, "POST", "/api/upgrade/check", body)


@pytest.mark.parametrize("why", [ValueError("cannot list listening services here: `ss` (Linux) is missing"),
                                 OSError("ss failed")])
def test_a_machine_that_cannot_be_scanned_says_why_instead_of_failing_the_page(app, monkeypatch, why):
    def cannot():
        raise why
    monkeypatch.setattr(upgrade, "listening", cannot)
    status, out = call(app, "GET", "/api/upgrade/scan")
    assert status == 200 and out["rows"] == [] and out["fixable"] == [] and str(why) in out["problem"]


def test_without_openssl_35_the_page_says_so_instead_of_failing(app, monkeypatch):
    from acxelin_core import openssl
    def old(*a, **k):
        raise openssl.OpenSSLUnavailable("this machine's OpenSSL 3.0.13 is too old: post-quantum TLS needs OpenSSL 3.5 or newer")
    monkeypatch.setattr(upgrade, "live_group", old)
    status, out = call(app, "GET", "/api/upgrade/scan")
    assert status == 200 and out["rows"] == [] and "OpenSSL 3.5" in out["problem"]
