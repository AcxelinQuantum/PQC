"""Build what a customer receives for one product: its wheel, acxelin-core's and every third-party wheel they need, with the
product's installers, README, manual and other docs, licence, example settings and service units. Nothing of another product.

    python tools/wheelhouse.py readiness OUT [--openssl DIR]
    sh OUT/install.sh            (or double-click install.cmd on Windows)

--openssl DIR (or ACXELIN_WINDOWS_OPENSSL) adds a Windows OpenSSL 3.5+ build (libcrypto-N-x64.dll, libssl-N-x64.dll and its
licence) as OUT/openssl, which install.ps1 copies next to the product, so Windows needs no separate OpenSSL.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


# Where the folder installs offline: compiled wheels are fetched again for each. Intel Macs are left out because cffi 2.x
# publishes no wheel for them. The installers pick the newest of these Pythons they find.
PLATFORMS = ("manylinux2014_x86_64", "manylinux2014_aarch64", "win_amd64", "macosx_11_0_arm64")
PYTHONS = ("3.11", "3.12", "3.13", "3.14")
OTHER_SYSTEMS = {"win_amd64": {"mcp": ["pywin32==312"]}, "macosx_11_0_arm64": {"desktop": ["pyobjc-framework-Quartz>=7"]},
                 "manylinux2014_x86_64": {"desktop": ["python-xlib>=0.17"]}, "manylinux2014_aarch64": {"desktop": ["python-xlib>=0.17"]}}


def pip(*args):
    subprocess.run([sys.executable, "-m", "pip", *args], check=True)


def name(product):
    return tomllib.loads((ROOT / "products" / product / "pyproject.toml").read_text())["project"]["name"]


def extras(product):
    """The optional parts a customer gets, from products/<product>/extras: the release folder and a checkout install read the same file."""
    f = ROOT / "products" / product / "extras"
    return f.read_text(encoding="utf-8").strip() if f.exists() else ""


def build(product, out, extras=""):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    pip("wheel", "--quiet", "--wheel-dir", str(out), str(ROOT / "core"), f"{ROOT / 'products' / product}{extras}")
    # Acxelin's own wheels by file, so a package of the same name on PyPI can never stand in for them
    ours = [f"{dist}{extra} @ {next(out.glob(dist.replace('-', '_') + '-*.whl')).resolve().as_uri()}"
            for dist, extra in (("acxelin-core", ""), (name(product), extras))]
    for plat in PLATFORMS:
        for py in PYTHONS:
            target = ("--only-binary=:all:", "--platform", plat, "--python-version", py, "--implementation", "cp")
            pip("download", "--quiet", *target, "--dest", str(out), *ours)
            # pip judges sys_platform markers by the machine it runs on, not --platform: what only another system needs, by name
            only = [req for extra, reqs in OTHER_SYSTEMS.get(plat, {}).items() if extra in extras for req in reqs]
            if only:
                pip("download", "--quiet", *target, "--dest", str(out), *only)
            with tempfile.TemporaryDirectory() as t:  # the whole product must resolve from the folder alone, for each one
                pip("install", "--quiet", "--dry-run", "--ignore-installed", "--no-index", "--find-links", str(out), *target,
                    "--target", t, f"{name(product)}{extras}")
    return out


EXTRAS = {p: extras(p) for p in ("readiness", "tls", "vpn", "verify", "certificate") if extras(p)}
CUSTOMER = ["install.sh", "install.ps1", "install.cmd", "extras", "README.md", "LICENSE", "CHANGELOG.md", "docs", "config", "deploy/systemd"]


def openssl(folder, out):
    """Copy a Windows OpenSSL build and its licence into OUT/openssl."""
    src, dest = Path(folder), Path(out) / "openssl"
    dest.mkdir(parents=True, exist_ok=True)
    majors = sorted((int(f.name.split("-")[1]) for f in src.glob("libssl-*-x64.dll") if f.name.split("-")[1].isdigit()), reverse=True)
    major = next((n for n in majors if (src / f"libcrypto-{n}-x64.dll").exists()), None)
    if major is None:
        raise SystemExit(f"{src} holds no libcrypto-N-x64.dll and libssl-N-x64.dll pair")
    for dll in (src / f"libcrypto-{major}-x64.dll", src / f"libssl-{major}-x64.dll"):  # the newest pair only
        shutil.copy2(dll, dest / dll.name)
    licence = next((f for d in (src, src.parent) for f in sorted(d.glob("*")) if f.is_file() and f.stem.lower() in ("license", "licence")), None)
    if licence is None:
        raise SystemExit(f"no licence file next to {src}: OpenSSL's licence must ship with its libraries")
    shutil.copy2(licence, dest / "LICENSE.txt")
    return dest


def package(product, out, windows_openssl=None):
    out = build(product, out, EXTRAS.get(product, ""))
    src = ROOT / "products" / product
    for name in CUSTOMER:
        if (src / name).is_dir():
            shutil.copytree(src / name, out / name, dirs_exist_ok=True)
        elif (src / name).exists():
            shutil.copy2(src / name, out / name)
    if product in {"readiness", "verify"}:
        (out / "docs").mkdir(exist_ok=True)
        shutil.copy2(ROOT / "documents/customer-hosted-mcp.md", out / "docs/customer-hosted-mcp.md")
    if windows_openssl or os.environ.get("ACXELIN_WINDOWS_OPENSSL"):
        openssl(windows_openssl or os.environ["ACXELIN_WINDOWS_OPENSSL"], out)
    return out


if __name__ == "__main__":
    args = sys.argv[1:]
    dlls = args[args.index("--openssl") + 1] if "--openssl" in args else None
    args = [a for a in args if a not in ("--openssl", dlls)]
    print(package(args[0], args[1], dlls))
