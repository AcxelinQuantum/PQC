"""`acxelin-qguard upgrade nginx`: make the nginx a company already runs negotiate post-quantum key exchange, without a new proxy
or a new CA. nginx built with OpenSSL 3.5 already offers X25519MLKEM768 by default; what blocks it is a pinned classical
`ssl_ecdh_curve` list or TLS 1.3 switched off. Only those lines change, with a backup, `nginx -t`, a reload and a live check;
anything that fails is rolled back."""
import pytest

from acxelin_tls import upgrade


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    """No test may write to the real home folder, where the default backup folder is."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))

PINNED = """http {
    # Mozilla intermediate
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519:prime256v1:secp384r1;  # keep this order
    server {
        listen 443 ssl;
        server_name shop.example;
        ssl_certificate /etc/ssl/shop.pem;
        ssl_certificate_key /etc/ssl/shop.key;
    }
}
"""


def test_a_pinned_classical_list_gets_ml_kem_first_and_keeps_its_own_groups_and_comments():
    out, changes = upgrade.nginx_edit(PINNED)
    assert "ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:MLKEM1024:X25519:prime256v1:secp384r1;  # keep this order" in out
    assert "# Mozilla intermediate" in out and out.count("\n") == PINNED.count("\n")
    assert [c.directive for c in changes] == ["ssl_ecdh_curve"]


def test_tls_1_3_is_added_where_it_was_switched_off():
    out, changes = upgrade.nginx_edit("server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.2;\n}\n")
    assert "ssl_protocols TLSv1.2 TLSv1.3;" in out and [c.directive for c in changes] == ["ssl_protocols"]


@pytest.mark.parametrize("text", [
    "server {\n    listen 443 ssl;\n    ssl_certificate a.pem;\n}\n",                       # default: OpenSSL 3.5 already offers ML-KEM
    "http {\n    ssl_ecdh_curve auto;\n}\n",                                              # auto is OpenSSL's default list
    "http {\n    ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n",                             # already post-quantum
    "http {\n    # ssl_ecdh_curve X25519;\n    ssl_protocols TLSv1.3;\n}\n",            # a comment is not a directive
])
def test_nothing_changes_when_nothing_blocks_post_quantum(text):
    assert upgrade.nginx_edit(text) == (text, [])


def test_the_second_run_changes_nothing():
    once, _ = upgrade.nginx_edit(PINNED)
    assert upgrade.nginx_edit(once) == (once, [])


def test_the_files_come_from_nginx_t_including_its_includes():
    dump = ("nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\n"
            "# configuration file /etc/nginx/nginx.conf:\nhttp {\n    include /etc/nginx/sites-enabled/*;\n}\n\n"
            "# configuration file /etc/nginx/sites-enabled/shop:\nserver {\n    listen 127.0.0.1:9443 ssl;\n    server_name shop.example;\n}\n")
    files = upgrade.nginx_files(dump)
    assert list(files) == ["/etc/nginx/nginx.conf", "/etc/nginx/sites-enabled/shop"]
    assert upgrade.nginx_listeners(files) == [("127.0.0.1", 9443, "shop.example")]


@pytest.mark.parametrize("line,want", [("listen 443 ssl;", ("127.0.0.1", 443)), ("listen [::]:8443 ssl http2;", ("127.0.0.1", 8443)),
                                       ("listen 0.0.0.0:443 ssl;", ("127.0.0.1", 443)), ("listen 10.0.0.5:443 ssl;", ("10.0.0.5", 443))])
def test_tls_listeners_are_checked_on_this_machine(line, want):
    files = {"a.conf": f"server {{\n    {line}\n    server_name _;\n}}\nserver {{\n    listen 80;\n}}\n"}
    assert upgrade.nginx_listeners(files) == [(*want, "localhost")]


class FakeNginx:
    """nginx -V, -T, -t and -s reload, answered from memory; the files are real ones in tmp_path."""

    def __init__(self, tmp_path, openssl="OpenSSL 3.5.5 27 Jan 2026", test_ok=True):
        self.conf = tmp_path / "nginx.conf"
        self.conf.write_text(PINNED, encoding="utf-8")
        self.openssl, self.test_ok, self.calls = openssl, test_ok, []

    def __call__(self, args):
        self.calls.append(args[1:])
        if args[1:] == ["-V"]:
            return 0, f"nginx version: nginx/1.28.0\nbuilt with {self.openssl}\n"
        if args[1:] == ["-T"]:
            # as on a real server: nginx's own messages arrive on stderr after the dump, and are not part of any file
            return 0, (f"# configuration file {self.conf}:\n" + self.conf.read_text(encoding="utf-8")
                       + f"nginx: the configuration file {self.conf} syntax is ok\nnginx: configuration file {self.conf} test is successful\n")
        if args[1:] == ["-t"]:
            return (0, "syntax is ok") if self.test_ok else (1, "nginx: [emerg] unknown group")
        return 0, ""


def test_nginx_on_an_older_openssl_is_refused_and_nothing_is_written(tmp_path):
    fake = FakeNginx(tmp_path, openssl="OpenSSL 3.0.13 30 Jan 2024")
    with pytest.raises(ValueError, match="OpenSSL 3.0.13.*3.5"):
        upgrade.nginx(apply=True, run=fake, backups=tmp_path / "b")
    assert fake.conf.read_text(encoding="utf-8") == PINNED and ["-s", "reload"] not in fake.calls


def test_a_failed_nginx_test_restores_every_file_byte_for_byte(tmp_path):
    fake = FakeNginx(tmp_path, test_ok=False)
    with pytest.raises(ValueError, match="nginx -t refused.*unknown group.*restored"):
        upgrade.nginx(apply=True, run=fake, backups=tmp_path / "b")
    assert fake.conf.read_text(encoding="utf-8") == PINNED and ["-s", "reload"] not in fake.calls


def test_a_failed_live_check_rolls_back_and_reloads_the_old_config(tmp_path):
    fake = FakeNginx(tmp_path)
    with pytest.raises(ValueError, match="rolled back"):
        upgrade.nginx(apply=True, run=fake, check=lambda host, port, name: None, backups=tmp_path / "b", sleep=lambda s: None)
    assert fake.conf.read_text(encoding="utf-8") == PINNED and fake.calls.count(["-s", "reload"]) == 2


def test_a_dry_run_only_reports(tmp_path):
    fake = FakeNginx(tmp_path)
    report = upgrade.nginx(apply=False, run=fake, backups=tmp_path / "b")
    assert fake.conf.read_text(encoding="utf-8") == PINNED and ["-t"] not in fake.calls
    assert "ssl_ecdh_curve" in report and "--apply" in report


def test_apply_writes_a_backup_reloads_and_reports_the_live_group(tmp_path):
    fake = FakeNginx(tmp_path)
    report = upgrade.nginx(apply=True, run=fake, check=lambda host, port, name: "X25519MLKEM768", backups=tmp_path / "b")
    edited = fake.conf.read_text(encoding="utf-8")
    assert edited == PINNED.replace("ssl_ecdh_curve X25519:", "ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:MLKEM1024:X25519:"),         "only the one directive changes; the file is edited as it is on disk, never rebuilt from nginx -T's output"
    assert [f.read_text(encoding="utf-8") for f in (tmp_path / "b").glob("*.conf")] == [PINNED]
    assert "127.0.0.1:443" in report and "post-quantum" in report and "--rollback" in report
    assert upgrade.nginx(rollback=True, run=fake, backups=tmp_path / "b") and fake.conf.read_text(encoding="utf-8") == PINNED


def test_backups_live_outside_every_folder_nginx_reads(tmp_path):
    """Live run: a backup beside the file in sites-enabled/ was loaded by nginx's `include sites-enabled/*` as a second copy of the
    site, and the next run tried to "fix" the backup too. Backups go to QGuard's own folder, with a list of where each came from."""
    fake, store = FakeNginx(tmp_path), tmp_path / "home" / "upgrade-backups"
    upgrade.nginx(apply=True, run=fake, check=lambda h, p, n: "X25519MLKEM768", backups=store)
    assert sorted(f.name for f in tmp_path.iterdir()) == ["home", "nginx.conf"], "nothing new next to the config"
    assert "nothing blocks it" in upgrade.nginx(run=fake, check=lambda h, p, n: "X25519MLKEM768", backups=store)
    upgrade.nginx(rollback=True, run=fake, backups=store, sleep=lambda s: None)
    assert fake.conf.read_text(encoding="utf-8") == PINNED
    assert not list(store.iterdir()), "a rollback leaves no backup behind to be restored twice"


def test_the_live_check_waits_out_a_graceful_reload(tmp_path):
    """nginx reloads gracefully: for a moment, old workers still answer with the old settings."""
    answers = iter([None, "x25519", "X25519MLKEM768"])
    report = upgrade.nginx(apply=True, run=FakeNginx(tmp_path), check=lambda h, p, n: next(answers),
                           backups=tmp_path / "b", sleep=lambda s: None)
    assert "X25519MLKEM768 (post-quantum)" in report
