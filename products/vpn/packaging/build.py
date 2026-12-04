"""Build the Acxelin QIPVPN installer for this operating system, or check an installed one.

    python products/vpn/packaging/build.py --openssl DIR    Windows: DIR holds libssl-3-x64.dll; macOS: openssl@3's lib folder
    LD_LIBRARY_PATH=DIR python products/vpn/packaging/build.py    Linux: DIR is OpenSSL 3.5's lib folder
    python products/vpn/packaging/build.py smoke PROGRAM     check an installed acxelin-vpn

Writes dist/installers/ (at the repository root): : Acxelin-QIPVPN-VERSION-Setup.exe (Inno Setup), Acxelin-QIPVPN-VERSION.dmg, or acxelin-vpn_VERSION_ARCH.deb.
Needs PyInstaller and the desktop extra; on Windows, Inno Setup 6 and internet access for OpenVPN's installer. The installers
are not code-signed."""
import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path

from acxelin_vpn import __version__

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DIST, BUILD = ROOT / "dist", ROOT / "build" / "installer"
NAME = "Acxelin VPN"
CHECK = "from acxelin_core import openssl; print(openssl.lib().version)"

# OpenVPN's own Windows installer, unchanged, which the Setup runs only when OpenVPN 2.7 or newer is missing; its licence and
# source go with it. Both files are pinned: a download with another SHA-256 stops the build. The source tarball is the one
# the gateway image builds (deploy/Dockerfile pins the same hash).
OPENVPN = "2.7.9"
OPENVPN_MSI = ("https://swupdate.openvpn.org/community/releases/OpenVPN-2.7.9-I002-amd64.msi",
               "d050efadc6cabc4e304eb810dd7fedfc54b859d34730ab9cdcb22d61eb86ab7a")
OPENVPN_SOURCE = ("https://swupdate.openvpn.org/community/releases/openvpn-2.7.9.tar.gz",
                  "c42a6ed892ddfe2d6e3317a5040f19bec5827564affb2fe3f2b3904a94daacb1")
OPENVPN_FEATURES = "OpenVPN,Drivers,Drivers.OvpnDco,Drivers.TAPWindows6"  # the MSI's Feature table: openvpn.exe, its service, both drivers
OPENVPN_NOTICE = f"""OpenVPN {OPENVPN}, included with the Acxelin QIPVPN Setup for Windows

The Setup carries OpenVPN's own Windows installer, {OPENVPN_MSI[0].rsplit('/', 1)[1]}, exactly as OpenVPN Inc. publishes and
signs it (SHA-256 {OPENVPN_MSI[1]}), and runs it only when OpenVPN 2.7 or newer is not installed. Acxelin Quantum did not
change it. OpenVPN is free software under the GNU General Public License version 2; COPYING and COPYRIGHT.GPL, next to this
file, are its licence. OpenVPN's installer also installs its own licence files in OpenVPN's folder.

Source code: OpenVPN {OPENVPN}'s complete source is at {OPENVPN_SOURCE[0]}
(SHA-256 {OPENVPN_SOURCE[1]}), and the sources of the other parts of OpenVPN's Windows installer are listed at
https://github.com/OpenVPN/openvpn-build. For three years from the date this Setup was published, Acxelin Quantum will also
give anyone who asks a copy of that source on a physical medium or by download, for no more than the cost of providing it:
ask through https://acxelinquantum.github.io/PQC/.
"""


def fetch(url, sha256):
    """A pinned download, kept in the build folder; a file with any other SHA-256 ends the build."""
    path = BUILD / "downloads" / url.rsplit("/", 1)[1]
    digest = lambda: hashlib.sha256(path.read_bytes()).hexdigest()
    if not path.is_file() or digest() != sha256:
        path.parent.mkdir(parents=True, exist_ok=True)
        print("downloading", url, flush=True)
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "acxelin-build"}), timeout=300) as r:  # the default agent gets 403
                path.write_bytes(r.read())
        except OSError as e:
            raise SystemExit(f"could not download {url} ({e}); the Windows Setup includes it, so it cannot be built without it") from None
        if digest() != sha256:
            found = digest()
            path.unlink()
            raise SystemExit(f"{url} is not the pinned file: SHA-256 {found}, expected {sha256}. Check the new release and update the pin in build.py")
    return path


def openvpn_files():
    """OpenVPN's installer for the Setup, with its licence (from the pinned source tarball) and where to get its source."""
    out = BUILD / "openvpn"
    shutil.rmtree(out, ignore_errors=True)
    (out / "licence").mkdir(parents=True)
    shutil.copy2(fetch(*OPENVPN_MSI), out / "OpenVPN.msi")
    with tarfile.open(fetch(*OPENVPN_SOURCE)) as t:
        for name in ("COPYING", "COPYRIGHT.GPL"):
            (out / "licence" / name).write_bytes(t.extractfile(f"openvpn-{OPENVPN}/{name}").read())
    (out / "licence" / "OpenVPN-NOTICE.txt").write_text(OPENVPN_NOTICE, encoding="utf-8")
    return out


def run(*cmd, **kw):
    """Run a step, echoing its output; a failure ends the build with the step's last lines as the reason."""
    print("+", " ".join(map(str, cmd)), flush=True)
    r = subprocess.run([str(c) for c in cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", **kw)
    print(r.stdout, flush=True)
    if r.returncode:
        raise SystemExit(f"{Path(str(cmd[0])).name} failed ({r.returncode}): " + " | ".join(r.stdout.strip().splitlines()[-12:]))
    return r


def icon():
    from acxelin_vpn.desktop import image
    BUILD.mkdir(parents=True, exist_ok=True)
    big = image("protected", 1024 if sys.platform == "darwin" else 256)
    if os.name == "nt":
        path = BUILD / "acxelin-vpn.ico"
        big.save(path, sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    elif sys.platform == "darwin":
        path = BUILD / "acxelin-vpn.icns"
        big.save(path)
    else:
        path = BUILD / "acxelin-vpn.png"
        big.save(path)
    return path


def openssl(folder):
    """The OpenSSL 3.5 libraries to ship, refused unless they really are 3.5 or newer. On macOS they are rewired to load
    each other from inside the app instead of from Homebrew's folder."""
    if not folder:
        return None
    src, out = Path(folder), BUILD / "openssl"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    names = ("libcrypto-3-x64.dll", "libssl-3-x64.dll") if os.name == "nt" else ("libcrypto.3.dylib", "libssl.3.dylib")
    for n in names:
        shutil.copy2(src / n, out / n)
        os.chmod(out / n, 0o644)  # Homebrew's copies are read-only; install_name_tool and codesign need to write
    if sys.platform == "darwin":
        run("install_name_tool", "-id", "@loader_path/libcrypto.3.dylib", out / "libcrypto.3.dylib")
        run("install_name_tool", "-id", "@loader_path/libssl.3.dylib", out / "libssl.3.dylib")
        deps = subprocess.run(["otool", "-L", str(out / "libssl.3.dylib")], capture_output=True, text=True, check=True).stdout
        for line in deps.splitlines()[1:]:
            dep = line.strip().split(" ")[0]
            if dep.endswith("libcrypto.3.dylib"):
                run("install_name_tool", "-change", dep, "@loader_path/libcrypto.3.dylib", out / "libssl.3.dylib")
        for n in names:
            run("codesign", "--force", "--sign", "-", out / n)
    version = subprocess.run([sys.executable, "-c", CHECK], env=os.environ | {"ACXELIN_OPENSSL": str(out)}, capture_output=True, text=True)
    if version.returncode:
        raise SystemExit(f"the OpenSSL in {src} is not usable for post-quantum TLS: {version.stderr.strip()[-400:]}")
    print("bundling", version.stdout.strip(), flush=True)
    return out


def bundle(libs):
    env = os.environ | {"ACXELIN_ICON": str(icon()), "ACXELIN_VERSION": __version__}
    if libs:
        env["ACXELIN_OPENSSL"] = str(libs)
    elif sys.platform.startswith("linux"):
        check = subprocess.run([sys.executable, "-c", CHECK], capture_output=True, text=True)
        if check.returncode:
            raise SystemExit("run this with LD_LIBRARY_PATH pointing at OpenSSL 3.5's lib folder, so the package carries it: "
                             + check.stderr.strip()[-300:])
        print("bundling", check.stdout.strip(), flush=True)
    run(sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--distpath", DIST / "bundle", "--workpath", BUILD / "pyinstaller",
        HERE / "acxelin-vpn.spec", env=env)
    return DIST / "bundle"


ISS = r'''#define Version "{version}"
[Setup]
AppId={{{{6B0F3C1E-5A7D-4E2B-9C8A-ACE1A1B00001}}
AppName=Acxelin QIPVPN
AppVersion={{#Version}}
AppPublisher=Acxelin Quantum
AppPublisherURL=https://acxelinquantum.github.io/PQC/
DefaultDirName={{autopf}}\Acxelin VPN
DisableProgramGroupPage=yes
OutputDir={out}
OutputBaseFilename=Acxelin-QIPVPN-{{#Version}}-Setup
SetupIconFile={icon}
UninstallDisplayIcon={{app}}\Acxelin VPN.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes

[Tasks]
Name: "startatlogin"; Description: "Show Acxelin QIPVPN in the tray when I log in"
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Files]
Source: "{bundle}\*"; DestDir: "{{app}}"; Flags: recursesubdirs ignoreversion
Source: "{openvpn}\OpenVPN.msi"; Flags: dontcopy
Source: "{openvpn}\licence\*"; DestDir: "{{app}}\OpenVPN"; Flags: ignoreversion

[InstallDelete]
Type: files; Name: "{{autoprograms}}\Acxelin VPN.lnk"
Type: files; Name: "{{autodesktop}}\Acxelin VPN.lnk"
Type: files; Name: "{{autoprograms}}\Acxelin QVPN.lnk"
Type: files; Name: "{{autodesktop}}\Acxelin QVPN.lnk"

[Icons]
Name: "{{autoprograms}}\Acxelin QIPVPN"; Filename: "{{app}}\Acxelin VPN.exe"
Name: "{{autodesktop}}\Acxelin QIPVPN"; Filename: "{{app}}\Acxelin VPN.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Acxelin VPN"; ValueData: """{{app}}\Acxelin VPN.exe"" desktop --background"; Tasks: startatlogin; Flags: uninsdeletevalue

[Run]
Filename: "{{app}}\Acxelin VPN.exe"; Description: "Open Acxelin QIPVPN"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{{sys}}\taskkill.exe"; Parameters: "/F /IM ""Acxelin VPN.exe"""; Flags: runhidden; RunOnceId: "StopAcxelinVPN"

[Code]
var
  OpenVPNPage: TOutputMsgWizardPage;
  OpenVPNFailed: String;

function NeedsOpenVPN(): Boolean;
var
  MS, LS: Cardinal;
begin
  Result := not GetVersionNumbers(ExpandConstant('{{commonpf64}}\OpenVPN\bin\openvpn.exe'), MS, LS) or (MS < $00020007);
end;

procedure InitializeWizard();
begin
  OpenVPNPage := CreateOutputMsgPage(wpSelectTasks, 'OpenVPN {openvpn_version}',
    'Acxelin QIPVPN connects with OpenVPN, which this Setup installs for you.',
    'OpenVPN 2.7 or newer is not installed on this computer. This Setup includes OpenVPN''s own installer, unchanged and signed ' +
    'by OpenVPN Inc., and runs it after Acxelin QIPVPN: it adds OpenVPN {openvpn_version} and its network drivers. OpenVPN is ' +
    'free software from OpenVPN Inc. under the GNU GPL version 2; its licence and where to get its source are in the OpenVPN ' +
    'folder of Acxelin QIPVPN''s install folder. OpenVPN stays installed if you remove Acxelin QIPVPN; remove it in Settings > Apps.');
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := (PageID = OpenVPNPage.ID) and not NeedsOpenVPN();
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Code: Integer;
begin
  if (CurStep = ssPostInstall) and NeedsOpenVPN() then
  begin
    WizardForm.StatusLabel.Caption := 'Running OpenVPN''s own installer for OpenVPN {openvpn_version}...';
    ExtractTemporaryFile('OpenVPN.msi');
    if not Exec(ExpandConstant('{{sys}}\msiexec.exe'), '/i "' + ExpandConstant('{{tmp}}\OpenVPN.msi') + '" /qn /norestart ADDLOCAL={openvpn_features}',
                '', SW_HIDE, ewWaitUntilTerminated, Code) then
      Code := -1;
    Log('OpenVPN''s installer exited with ' + IntToStr(Code));
    if (Code <> 0) and (Code <> 3010) then
      OpenVPNFailed := 'OpenVPN''s installer stopped with code ' + IntToStr(Code) + '. ';
  end;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if (CurPageID = wpFinished) and NeedsOpenVPN() then
    WizardForm.FinishedLabel.Caption := WizardForm.FinishedLabel.Caption + #13#10#13#10 + OpenVPNFailed +
      'OpenVPN 2.7 is not installed yet. Run this Setup again, or install OpenVPN 2.7 from https://openvpn.net/community-downloads/ before you connect.';
end;
'''


def windows(folder, out):
    iscc = shutil.which("iscc") or next((str(p) for p in (Path(os.environ.get(v, "")) / "Inno Setup 6" / "ISCC.exe"
                                                          for v in ("PROGRAMFILES(X86)", "PROGRAMFILES")) if p.is_file()), None)
    if not iscc:
        raise SystemExit("Inno Setup 6 is needed to build the Windows installer (choco install innosetup)")
    script = BUILD / "acxelin-vpn.iss"
    script.write_text(ISS.format(version=__version__, out=out, icon=BUILD / "acxelin-vpn.ico", bundle=folder / NAME, openvpn=openvpn_files(),
                                 openvpn_version=OPENVPN, openvpn_features=OPENVPN_FEATURES), encoding="utf-8")
    run(iscc, "/Q", script)
    return out / f"Acxelin-QIPVPN-{__version__}-Setup.exe"


def macos(folder, out):
    stage = BUILD / "dmg"
    shutil.rmtree(stage, ignore_errors=True)
    stage.mkdir(parents=True)
    run("ditto", folder / f"{NAME}.app", stage / f"{NAME}.app")
    (stage / "Applications").symlink_to("/Applications")
    (stage / "Before you connect.txt").write_text("Acxelin QIPVPN connects with OpenVPN 2.7, which is installed separately: brew install openvpn, "
                                                  "or Tunnelblick from https://tunnelblick.net/.\n", encoding="utf-8")
    dmg = out / f"Acxelin-QIPVPN-{__version__}.dmg"
    dmg.unlink(missing_ok=True)
    run("hdiutil", "create", "-volname", NAME, "-srcfolder", stage, "-ov", "-format", "UDZO", dmg)
    return dmg


def linux(folder, out):
    arch = subprocess.run(["dpkg", "--print-architecture"], capture_output=True, text=True, check=True).stdout.strip()
    stage = BUILD / "deb"
    shutil.rmtree(stage, ignore_errors=True)
    app = stage / "opt" / "acxelin-vpn"
    shutil.copytree(folder / NAME, app, symlinks=True)
    (stage / "usr" / "bin").mkdir(parents=True)
    (stage / "usr" / "bin" / "acxelin-vpn").symlink_to("/opt/acxelin-vpn/acxelin-vpn")
    (stage / "usr" / "bin" / "acxelin-qipvpn").symlink_to("/opt/acxelin-vpn/acxelin-vpn")
    icons = stage / "usr" / "share" / "icons" / "hicolor" / "256x256" / "apps"
    icons.mkdir(parents=True)
    shutil.copy2(BUILD / "acxelin-vpn.png", icons / "acxelin-vpn.png")
    apps = stage / "usr" / "share" / "applications"
    apps.mkdir(parents=True)
    (apps / "acxelin-vpn.desktop").write_text(
        "[Desktop Entry]\nType=Application\nName=Acxelin QIPVPN\nComment=Post-quantum VPN: connect, and see whether this computer is protected\n"
        'Exec="/opt/acxelin-vpn/Acxelin VPN"\nIcon=acxelin-vpn\nTerminal=false\nCategories=Network;Security;\n', encoding="utf-8")
    (stage / "DEBIAN").mkdir()
    size = sum(f.stat().st_size for f in stage.rglob("*") if f.is_file() and not f.is_symlink()) // 1024
    (stage / "DEBIAN" / "control").write_text(
        f"Package: acxelin-vpn\nVersion: {__version__}\nArchitecture: {arch}\nMaintainer: Acxelin Quantum <noreply@acxelin.example>\n"
        f"Installed-Size: {size}\nDepends: openvpn (>= 2.7), pkexec | policykit-1\nSection: net\nPriority: optional\n"
        "Homepage: https://acxelinquantum.github.io/PQC/\nDescription: Acxelin QIPVPN, the post-quantum VPN client\n"
        " A tray icon that shows whether this computer is protected, and a window to join from an\n"
        " invitation file, connect and disconnect. OpenSSL 3.5 is included; OpenVPN is not:\n"
        " connecting needs OpenVPN 2.7 or newer (Ubuntu 26.04's openvpn package, or OpenVPN's own\n"
        " repository where the distribution has an older one).\n", encoding="utf-8")
    deb = out / f"acxelin-vpn_{__version__}_{arch}.deb"
    run("dpkg-deb", "--root-owner-group", "--build", stage, deb)
    return deb


def smoke(program):
    """An installed package works: post-quantum TLS loads from the OpenSSL inside it, and its VPN service starts, answers on
    its loopback API, and stops when asked."""
    from acxelin_vpn import app, desktop
    doctor = subprocess.run([program, "doctor", "--json"], capture_output=True, text=True, timeout=180)
    try:
        report = json.loads(doctor.stdout)
    except ValueError:
        raise SystemExit(f"{program} doctor --json gave no report ({doctor.returncode}): {(doctor.stdout + doctor.stderr)[-1500:]}") from None
    tls = [c for c in report["checks"] if c["product"] == "key agreement"]
    if not tls or tls[0]["level"] != "ok":
        raise SystemExit(f"post-quantum TLS is not available in the package: {tls}")
    print("key agreement:", tls[0]["message"], flush=True)
    with tempfile.TemporaryDirectory() as d:
        session = Path(d) / "qvpn.desktop.json"
        port = desktop.free_port()
        session.write_text(json.dumps({"port": port, "token": "smoke-test-key-0123456789abcdef"}))
        service = subprocess.Popen([program, "app", "--no-apply", "--no-browser", "--session", str(session), "--folder", d])
        try:
            for _ in range(120):
                try:
                    state = app.request(port, "smoke-test-key-0123456789abcdef", "GET", "/api/state")
                    break
                except OSError:
                    time.sleep(0.5)
            else:
                raise SystemExit("the packaged VPN service did not answer: " + (Path(d) / "qvpn.service.log").read_text(errors="replace")[-2000:])
            print("service:", state["status"]["state"], flush=True)
            app.request(port, "smoke-test-key-0123456789abcdef", "POST", "/api/quit")
            service.wait(60)
        finally:
            if service.poll() is None:
                service.kill()
    if service.returncode:
        raise SystemExit(f"the packaged VPN service exited with {service.returncode}")
    print("smoke test passed", flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("action", nargs="?", choices=("build", "smoke"), default="build")
    ap.add_argument("program", nargs="?", help="smoke: the installed acxelin-vpn program")
    ap.add_argument("--openssl", help="Windows/macOS: the folder with OpenSSL 3.5's libraries to bundle")
    a = ap.parse_args()
    if a.action == "smoke":
        return smoke(a.program)
    out = DIST / "installers"
    out.mkdir(parents=True, exist_ok=True)
    folder = bundle(openssl(a.openssl))
    made = windows(folder, out) if os.name == "nt" else macos(folder, out) if sys.platform == "darwin" else linux(folder, out)
    print(f"built {made} ({made.stat().st_size // (1 << 20)} MB) for {platform.system()} {platform.machine()}", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (SystemExit, Exception) as e:
        reason = e.code if isinstance(e, SystemExit) else f"{e.__class__.__name__}: {e}"
        if reason not in (None, 0) and os.environ.get("GITHUB_ACTIONS") == "true":  # the reason, where CI shows it
            print("::error title=Acxelin VPN installer::" + str(reason).replace("%", "%25").replace("\r", "").replace("\n", "%0A"), flush=True)
        raise
