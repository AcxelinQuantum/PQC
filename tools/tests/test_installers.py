"""The one-command installers: a client runs ./install.sh (Linux, macOS) or install.ps1 (Windows, tested in CI) and gets a
working command on PATH, from a checkout or offline from a release wheelhouse."""
import os
import re
import shutil
import signal
import subprocess
import sys
import time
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


def broken_folder(tmp_path, wheel=True):
    """A release folder whose install fails (a wheel that is not acxelin's, or none at all), and an installed copy to keep."""
    house = tmp_path / "house"
    house.mkdir()
    shutil.copyfile(ROOT / "products/tls/install.sh", house / "install.sh")
    if wheel:
        (house / "other-0-py3-none-any.whl").write_bytes(b"not a wheel")
    kept = tmp_path / "prefix/tls/kept"
    kept.parent.mkdir(parents=True)
    kept.write_text("the working install")
    return house, kept


@posix
def test_installer_uses_an_older_supported_python_when_the_newest_lacks_ensurepip(tmp_path):
    fake = tmp_path / "python-path"
    fake.mkdir()
    newest = fake / "python3.14"
    newest.write_text(f"""#!/bin/sh
case "$2" in
    *sys.exit*) exit 0 ;;
    *sys.version_info*) printf '3.14\n' ;;
    venv) touch {tmp_path}/newest-used; exit 1 ;;
    *) exit 1 ;;
esac
""")
    newest.chmod(0o755)
    (fake / "python3.13").symlink_to(Path(sys.executable).resolve())
    house, _ = broken_folder(tmp_path)
    env = {**os.environ, "PATH": f"{fake}:/usr/bin:/bin", "ACXELIN_PREFIX": str(tmp_path / "prefix"),
           "ACXELIN_BIN": str(tmp_path / "bin")}
    r = subprocess.run(["sh", str(house / "install.sh")], capture_output=True, text=True, env=env, cwd=tmp_path, timeout=120)
    assert not (tmp_path / "newest-used").exists() and "cannot make environments" not in r.stderr, r.stderr
    assert r.returncode != 0 and "No matching distribution found for acxelin-qguard" in r.stderr, "pip ran in the older Python's venv"


@posix
def test_installing_from_the_wrong_folder_leaves_the_installed_copy_alone(tmp_path):
    house, kept = broken_folder(tmp_path, wheel=False)
    r = install(house / "install.sh", tmp_path)
    assert r.returncode == 1 and "Run this script from a release wheelhouse folder" in r.stderr
    assert kept.read_text() == "the working install"


@posix
def test_a_failed_install_puts_the_installed_copy_back(tmp_path):
    house, kept = broken_folder(tmp_path)
    r = install(house / "install.sh", tmp_path)
    assert r.returncode != 0 and "unchanged" in r.stderr, r.stdout + r.stderr
    assert kept.read_text() == "the working install" and not (tmp_path / "prefix/tls.old").exists()


@posix
def test_an_interrupted_install_puts_the_installed_copy_back(tmp_path):
    house, kept = broken_folder(tmp_path)
    slow = tmp_path / "py/python3.14"
    slow.parent.mkdir()
    slow.write_text(f'#!/bin/sh\n[ "$2" = venv ] && sleep 30\nexec {Path(sys.executable).resolve()} "$@"\n')
    slow.chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k not in ("VIRTUAL_ENV", "PYTHONPATH")}
    env |= {"ACXELIN_PREFIX": str(tmp_path / "prefix"), "ACXELIN_BIN": str(tmp_path / "bin"), "PATH": f"{slow.parent}:/usr/bin:/bin"}
    p = subprocess.Popen(["sh", str(house / "install.sh")], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, cwd=tmp_path,
                         start_new_session=True)
    for _ in range(100):
        if not kept.exists():
            break
        time.sleep(0.1)
    os.killpg(p.pid, signal.SIGINT)  # Ctrl+C reaches the installer and the step it is running
    out, err = p.communicate(timeout=60)
    assert p.returncode != 0 and kept.read_text() == "the working install", out + err


@posix
@slow
@pytest.mark.parametrize("product,first", [("readiness", "scan"), ("tls", "console"), ("vpn", "join")])
def test_install_from_a_checkout_then_use_reinstall_and_uninstall(tmp_path, product, first):
    r = install(ROOT / f"products/{product}/install.sh", tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    name = {"readiness": "acxelin-qreadiness", "tls": "acxelin-qguard", "vpn": "acxelin-qipvpn"}[product]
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
    out = subprocess.run([str(tmp_path / "bin/acxelin-tls"), "--version"], capture_output=True, text=True)
    assert out.returncode == 0 and out.stdout.startswith("acxelin-qguard "), out.stderr  # the 1.x name still runs
    out = subprocess.run([str(tmp_path / "bin/acxelin-tls"), "ca", "init", "--name", "R", "--dir", str(tmp_path / "pki")], capture_output=True, text=True)
    assert out.returncode == 2 and "acxelin-qcertificate init" in out.stderr and not (tmp_path / "pki").exists(), out.stderr


@posix
@slow
def test_the_vpn_release_folder_installs_offline_and_carries_its_units(tmp_path):
    sys.path.insert(0, str(ROOT / "tools"))
    from wheelhouse import package
    house = package("vpn", tmp_path / f"acxelin-qipvpn-{version('vpn')}-wheelhouse")
    shipped = {p.relative_to(house).as_posix() for p in house.rglob("*") if p.is_file()}
    units = {f"deploy/systemd/{u}" for u in ("acxelin-vpn-ipsec.service", "acxelin-vpn-openvpn.service", "strongswan-pqc.service",
                                              "acxelin-vpn-enroll.service", "acxelin-vpn-ca-maintain.service", "acxelin-vpn-ca-maintain.timer")}
    assert {"install.sh", "install.ps1", "README.md", "LICENSE", "CHANGELOG.md", "docs/manual.md", "config/site-hq.toml",
            "config/gateway.toml"} | units <= shipped
    assert any(n.startswith("vici-") for n in shipped), "a gateway installs acxelin-qipvpn[vpn] from the folder, offline"
    assert not [n for n in shipped if n.startswith(("acxelin_readiness", "acxelin_tls"))], shipped
    r = install(house / "install.sh", tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "from the wheels next to it" in r.stdout and "acxelin-qipvpn join" in r.stdout
    cmd = str(tmp_path / "bin/acxelin-vpn")
    assert "usage: acxelin-qipvpn" in subprocess.run([cmd, "--help"], capture_output=True, text=True).stdout
    doctor = subprocess.run([cmd, "doctor"], capture_output=True, text=True)
    assert doctor.returncode in (0, 3) and f"acxelin-qipvpn {version('vpn')}" in doctor.stdout, doctor.stdout + doctor.stderr


SETTINGS = ("$title = ", "$menuItems = ", "$app = ", "$old = ", "$oldMenuItems = ", "title=", "menu_items=", "app=", "old=")


def test_the_installers_of_every_product_differ_only_in_the_product_name_and_its_shortcuts():
    for name in ("install.sh", "install.ps1", "install.cmd"):
        a, *rest = ("".join(line for line in re.sub(rf"\b{p}\b", "PRODUCT", (ROOT / f"products/{p}/{name}").read_text().replace(n, "NAME")).splitlines(True)
                            if not line.startswith(SETTINGS))
                    for p, n in (("tls", "qguard"), ("readiness", "qreadiness"), ("vpn", "qipvpn"), ("verify", "qverify"), ("certificate", "qcertificate")))
        assert all(a == b for b in rest), name


def test_windows_customers_double_click_and_the_wrappers_survive_any_user_name():
    for p in ("tls", "readiness", "vpn", "verify", "certificate"):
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
@pytest.mark.parametrize("product", ["tls", "readiness", "vpn", "verify", "certificate"])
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
    assert 'foreach ($c in @($cmd) + $old) { Remove-Item -Force (Join-Path $bin "$c.cmd"), (Join-Path $bin "$c.exe")' in ps1


def test_the_installers_say_how_long_the_silent_step_takes():
    """Customer journey: one to two and a half minutes without a word looked like a hang."""
    for name in ("install.ps1", "install.sh"):
        assert "takes one to three minutes" in (ROOT / f"products/tls/{name}").read_text(), name


@pytest.mark.skipif(os.name != "nt", reason="the Windows command wrapper")
def test_the_windows_wrapper_works_when_the_console_code_page_is_not_the_oem_one(tmp_path):
    """Expert walkthrough: an install folder with a non-ASCII name (ACXELIN_PREFIX) gave an OEM-encoded .cmd wrapper, which cmd
    misread in a UTF-8 console (chcp 65001): "The system cannot find the path specified", also for the installer's own doctor."""
    script = (ROOT / "products/vpn/install.ps1").read_text(encoding="utf-8")
    start = script.index("$exeDir = ")
    block = script[start:script.index("# Start Menu entries", start)]
    home, bin_ = tmp_path / "prefix ü" / "vpn", tmp_path / "bin"
    (home / "Scripts").mkdir(parents=True)
    bin_.mkdir()
    shutil.copyfile(Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe", home / "Scripts" / "acxelin-qipvpn.exe")
    setup = f"$home_ = '{home}'; $bin = '{bin_}'; $cmd = 'acxelin-qipvpn'; $old = 'acxelin-vpn'\n"
    (tmp_path / "w.ps1").write_text(setup + block, encoding="utf-8-sig")
    subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(tmp_path / "w.ps1")], check=True, timeout=60)
    (tmp_path / "run.bat").write_text(f'@chcp 65001 >nul\n@call "{bin_ / "acxelin-qipvpn.cmd"}" /c echo reached\n')
    r = subprocess.run(["cmd", "/d", "/c", str(tmp_path / "run.bat")], capture_output=True, text=True, timeout=60)
    assert "reached" in r.stdout, r.stdout + r.stderr


@pytest.mark.skipif(os.name != "nt", reason="install.ps1")
@pytest.mark.parametrize("wheel", [False, True])
def test_install_ps1_keeps_the_installed_copy_when_the_install_cannot_finish(tmp_path, wheel):
    """From a folder without wheels, or with a wheel that does not install, the copy already installed keeps working.
    Both stop before install.ps1 changes the account's PATH or Start Menu."""
    house, kept = broken_folder(tmp_path, wheel)
    shutil.copyfile(ROOT / "products/tls/install.ps1", house / "install.ps1")
    env = {k: v for k, v in os.environ.items() if k not in ("VIRTUAL_ENV", "PYTHONPATH")}
    env |= {"ACXELIN_PREFIX": str(tmp_path / "prefix"), "ACXELIN_BIN": str(tmp_path / "bin"), "ACXELIN_MENU": str(tmp_path / "menu")}
    r = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(house / "install.ps1")],
                       capture_output=True, text=True, env=env, timeout=300)
    assert r.returncode == 1 and kept.read_text() == "the working install", r.stdout + r.stderr
    assert not (tmp_path / "prefix/tls.old").exists()


@pytest.mark.skipif(os.name != "nt", reason="the Windows command wrapper")
def test_windows_reinstall_with_acxelin_openssl_removes_stale_exe_that_would_shadow_cmd(tmp_path):
    """Reinstalling with ACXELIN_OPENSSL set after an earlier install without it must remove bin\\<cmd>.exe,
    otherwise Windows PATHEXT runs the stale .exe instead of the .cmd wrapper that exports ACXELIN_OPENSSL."""
    script = (ROOT / "products/tls/install.ps1").read_text(encoding="utf-8")
    start = script.index("$exeDir = ")
    block = script[start:script.index("# Start Menu entries", start)]
    home, bin_ = tmp_path / "prefix" / "tls", tmp_path / "bin"
    (home / "Scripts").mkdir(parents=True)
    bin_.mkdir()
    (home / "Scripts" / "acxelin-qguard.exe").write_bytes(b"new-exe")
    (bin_ / "acxelin-qguard.exe").write_bytes(b"stale-exe")
    setup = f"$home_ = '{home}'; $bin = '{bin_}'; $cmd = 'acxelin-qguard'; $old = @('acxelin-tls'); $env:ACXELIN_OPENSSL = 'C:\\openssl'\n"
    (tmp_path / "w.ps1").write_text(setup + block, encoding="utf-8-sig")
    subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(tmp_path / "w.ps1")], check=True, timeout=60)
    assert (bin_ / "acxelin-qguard.cmd").exists()
    assert not (bin_ / "acxelin-qguard.exe").exists()


def test_installers_warn_when_optional_extras_fallback_runs_and_posix_uninstall_stops_running_app():
    for p in ("tls", "readiness", "vpn", "verify", "certificate"):
        ps1 = (ROOT / f"products/{p}/install.ps1").read_text(encoding="utf-8")
        sh = (ROOT / f"products/{p}/install.sh").read_text(encoding="utf-8")
        assert "optional extras" in ps1 and "optional extras" in sh, p
        uninstall = sh[sh.index('if [ "${1:-}" = "--uninstall" ]'):sh.index("exit 0", sh.index('if [ "${1:-}" = "--uninstall" ]'))]
        assert "pkill -f" in uninstall, p
