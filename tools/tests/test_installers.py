"""The one-command installers: a client runs ./install.sh (Linux, macOS) or install.ps1 (Windows, tested in CI) and gets a
working command on PATH, from a checkout or offline from a release wheelhouse."""
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
posix = pytest.mark.skipif(os.name == "nt", reason="the POSIX installer; install.ps1 runs in Windows CI")
version = lambda p: tomllib.loads((ROOT / f"products/{p}/pyproject.toml").read_text())["project"]["version"]
slow = pytest.mark.skipif(os.environ.get("ACXELIN_INSTALL_TEST") != "1", reason="set ACXELIN_INSTALL_TEST=1")


def install(script, tmp_path, *args):
    env = {k: v for k, v in os.environ.items() if k not in ("VIRTUAL_ENV", "PYTHONPATH")}
    env |= {"ACXELIN_PREFIX": str(tmp_path / "prefix"), "ACXELIN_BIN": str(tmp_path / "bin"), "ACXELIN_APPLICATIONS": str(tmp_path / "apps"),
            "PATH": f"{Path(sys.executable).parent}:/usr/bin:/bin"}
    return subprocess.run(["sh", str(script), *args], capture_output=True, text=True, env=env, cwd=tmp_path, timeout=280)


@posix
@slow
@pytest.mark.parametrize("product,first", [("readiness", "scan"), ("tls", "console"), ("vpn", "join")])
def test_install_from_a_checkout_then_use_reinstall_and_uninstall(tmp_path, product, first):
    r = install(ROOT / f"products/{product}/install.sh", tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    name = {"readiness": "acxelin-qreadiness", "tls": "acxelin-qguard", "vpn": "acxelin-qvpn"}[product]
    cmd, old = tmp_path / "bin" / name, tmp_path / "bin" / f"acxelin-{product}"
    assert subprocess.run([str(cmd), "--version"], capture_output=True, text=True).stdout.strip() == f"{name} {version(product)}"
    was = subprocess.run([str(old), "--version"], capture_output=True, text=True)
    assert was.stdout.strip() == f"{name} {version(product)}" and f"now {name}" in was.stderr, "the 1.x name still works and says so"
    assert f"{name} {first}" in r.stdout, "the installer ends by saying what to do next"
    again = install(ROOT / f"products/{product}/install.sh", tmp_path)
    assert again.returncode == 0, again.stderr
    gone = install(ROOT / f"products/{product}/install.sh", tmp_path, "--uninstall")
    assert gone.returncode == 0 and not cmd.exists() and not old.exists() and not (tmp_path / "prefix" / product).exists()


@posix
@slow
def test_the_readiness_folder_installs_offline_everywhere_with_the_crawler(tmp_path):
    """The folder carries compiled wheels for every system it supports, and the installer adds the crawler, so a customer's
    offline scan follows values through JavaScript, TypeScript, Java and Go like the image and the sample report."""
    sys.path.insert(0, str(ROOT / "tools"))
    from wheelhouse import package
    house = package("readiness", tmp_path / f"acxelin-qreadiness-{version('readiness')}-wheelhouse")
    names = [w.name for w in house.glob("*.whl")]
    for dist in ("cryptography", "tree_sitter-", "tree_sitter_typescript"):
        for plat in ("win_amd64", "macosx_11_0_arm64", "manylinux2014_aarch64"):
            assert any(n.startswith(dist) and plat in n for n in names), (dist, plat)
    assert all(any(n.startswith("tree_sitter-") and f"cp{v}-" in n for n in names) for v in ("311", "312", "313", "314"))
    r = install(house / "install.sh", tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    python = tmp_path / "prefix/readiness/bin/python"
    assert subprocess.run([str(python), "-c", "import tree_sitter, tree_sitter_typescript"]).returncode == 0, "the crawler is installed"


@posix
@slow
def test_install_offline_from_a_release_wheelhouse(tmp_path):
    sys.path.insert(0, str(ROOT / "tools"))
    from wheelhouse import package
    house = package("tls", tmp_path / f"acxelin-qguard-{version('tls')}-wheelhouse")
    shipped = {p.relative_to(house).as_posix() for p in house.rglob("*") if p.is_file()}
    assert {"install.sh", "install.ps1", "README.md", "LICENSE", "docs/manual.md", "config/example.toml", "deploy/systemd/acxelin-tls-edge.service"} <= shipped
    assert not [n for n in shipped if n.startswith("acxelin_readiness")], shipped
    r = install(house / "install.sh", tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "from the wheels next to it" in r.stdout
    out = subprocess.run([str(tmp_path / "bin/acxelin-tls"), "ca", "init", "--name", "R", "--dir", str(tmp_path / "pki"), "--no-encrypt"], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr


@posix
@slow
def test_the_vpn_release_folder_installs_offline_and_carries_its_units(tmp_path):
    sys.path.insert(0, str(ROOT / "tools"))
    from wheelhouse import package
    house = package("vpn", tmp_path / f"acxelin-qvpn-{version('vpn')}-wheelhouse")
    shipped = {p.relative_to(house).as_posix() for p in house.rglob("*") if p.is_file()}
    units = {f"deploy/systemd/{u}" for u in ("acxelin-vpn-ipsec.service", "acxelin-vpn-openvpn.service", "strongswan-pqc.service",
                                              "acxelin-vpn-enroll.service", "acxelin-vpn-ca-maintain.service", "acxelin-vpn-ca-maintain.timer")}
    assert {"install.sh", "install.ps1", "README.md", "LICENSE", "CHANGELOG.md", "docs/manual.md", "config/site-hq.toml",
            "config/gateway.toml"} | units <= shipped
    assert any(n.startswith("vici-") for n in shipped), "a gateway installs acxelin-qvpn[vpn] from the folder, offline"
    assert not [n for n in shipped if n.startswith(("acxelin_readiness", "acxelin_tls"))], shipped
    r = install(house / "install.sh", tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "from the wheels next to it" in r.stdout and "acxelin-qvpn join" in r.stdout
    cmd = str(tmp_path / "bin/acxelin-vpn")
    assert "usage: acxelin-qvpn" in subprocess.run([cmd, "--help"], capture_output=True, text=True).stdout
    doctor = subprocess.run([cmd, "doctor"], capture_output=True, text=True)
    assert doctor.returncode in (0, 3) and f"acxelin-qvpn {version('vpn')}" in doctor.stdout, doctor.stdout + doctor.stderr


SETTINGS = ("$title = ", "$menuItems = ", "$app = ", "title=", "menu_items=", "app=")


def test_the_installers_of_every_product_differ_only_in_the_product_name_and_its_shortcuts():
    for name in ("install.sh", "install.ps1", "install.cmd"):
        a, *rest = ("".join(line for line in (ROOT / f"products/{p}/{name}").read_text().replace(n, "NAME").replace(p, "PRODUCT").splitlines(True)
                            if not line.startswith(SETTINGS))
                    for p, n in (("tls", "qguard"), ("readiness", "qreadiness"), ("vpn", "qvpn"), ("verify", "qverify")))
        assert all(a == b for b in rest), name


def test_windows_customers_double_click_and_the_wrappers_survive_any_user_name():
    for p in ("tls", "readiness", "vpn", "verify"):
        cmd = (ROOT / f"products/{p}/install.cmd").read_bytes()
        assert b'-ExecutionPolicy Bypass -File "%~dp0install.ps1" %*' in cmd and b"\r\n" in cmd
        assert "double-click `install.cmd`" in (ROOT / f"products/{p}/README.md").read_text(encoding="utf-8").lower(), p
    ps1 = (ROOT / "products/tls/install.ps1").read_text()
    assert '"%LOCALAPPDATA%"' in ps1, "the wrapper names the folder by variable, not by a path in one code page"
    assert "winget install Python.Python.3.13" in ps1 and "winget install ShiningLight.OpenSSL.Light" in ps1
    sys.path.insert(0, str(ROOT / "tools"))
    from wheelhouse import CUSTOMER, EXTRAS
    assert "install.cmd" in CUSTOMER and "extras" in CUSTOMER
    assert "desktop" in EXTRAS["vpn"] and "mcp" in EXTRAS["verify"], "the release carries the app and MCP"


@posix
@slow
def test_an_old_system_openssl_gets_a_way_forward_not_just_a_failure(tmp_path):
    fake = tmp_path / "fake"
    fake.mkdir()
    (fake / "openssl").write_text("#!/bin/sh\necho 'OpenSSL 3.0.13 30 Jan 2024'\n")
    (fake / "openssl").chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k not in ("VIRTUAL_ENV", "PYTHONPATH", "ACXELIN_OPENSSL", "LD_LIBRARY_PATH")}
    env |= {"ACXELIN_PREFIX": str(tmp_path / "prefix"), "ACXELIN_BIN": str(tmp_path / "bin"), "PATH": f"{fake}:{Path(sys.executable).parent}:/usr/bin:/bin"}
    r = subprocess.run(["sh", str(ROOT / "products/tls/install.sh")], capture_output=True, text=True, env=env, cwd=tmp_path, timeout=280)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "ACXELIN_OPENSSL=/path/to/openssl-3.5/lib sh " in r.stdout


@posix
@pytest.mark.skipif(not shutil.which("pwsh"), reason="needs PowerShell (GitHub's Ubuntu runners have it)")
@pytest.mark.parametrize("product", ["tls", "readiness", "vpn", "verify"])
def test_install_ps1_passes_py_its_arguments_whole(tmp_path, product):
    """With the Windows py launcher present, the Python check must run `py -3.14 -c CODE` (the newest the release folder has wheels for). A splatted string reached it as
    `py - 3 -c CODE`, and `-` made Python read a program from the console: the installer stopped at Python's >>> prompt."""
    script = (ROOT / f"products/{product}/install.ps1").read_text()
    probe = script[script.index("$py = $null"):script.index("if (-not $py)")]
    (tmp_path / "py").write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$(dirname "$0")/argv"\n')
    (tmp_path / "py").chmod(0o755)
    env = {**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"}
    subprocess.run(["pwsh", "-NoLogo", "-NoProfile", "-Command", probe], env=env, cwd=tmp_path, timeout=60, check=True)
    assert (tmp_path / "argv").read_text().splitlines()[:2] == ["-3.14", "-c"]


def test_the_release_folder_carries_one_windows_openssl_pair_with_its_licence(tmp_path):
    sys.path.insert(0, str(ROOT / "tools"))
    from wheelhouse import openssl
    src = tmp_path / "OpenSSL-Win64" / "bin"
    src.mkdir(parents=True)
    for n in ("libcrypto-3-x64.dll", "libssl-3-x64.dll", "libcrypto-4-x64.dll", "libssl-4-x64.dll"):
        (src / n).write_bytes(n.encode())
    with pytest.raises(SystemExit, match="licence"):
        openssl(src, tmp_path / "out")
    (src.parent / "license.txt").write_text("Apache License 2.0")
    dest = openssl(src, tmp_path / "out")
    assert sorted(p.name for p in dest.iterdir()) == ["LICENSE.txt", "libcrypto-4-x64.dll", "libssl-4-x64.dll"]


def test_windows_puts_a_real_exe_on_path_for_programs_that_start_it_without_a_shell():
    """Customer journey: an MCP client starting `acxelin-qverify` with a plain process spawn (no shell) found no .cmd and failed
    with ENOENT. The launcher .exe pip made is copied next to the .cmd wrapper, and uninstall removes it."""
    ps1 = (ROOT / "products/tls/install.ps1").read_text()
    assert r'Copy-Item -Force (Join-Path $home_ "Scripts\$c.exe") (Join-Path $bin "$c.exe")' in ps1
    assert '(Join-Path $bin "$cmd.exe"), (Join-Path $bin "$old.exe")' in ps1


def test_the_installers_say_how_long_the_silent_step_takes():
    """Customer journey: one to two and a half minutes without a word looked like a hang."""
    for name in ("install.ps1", "install.sh"):
        assert "takes one to three minutes" in (ROOT / f"products/tls/{name}").read_text(), name
