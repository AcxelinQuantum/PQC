"""Updates from the GitHub releases of the Acxelin repository: find the newest release of a product, download its wheelhouse,
check Acxelin's ML-DSA-87 signature on the archive and every file against SHA256SUMS, then run the installer inside it.

The only request a check makes is one GET to api.github.com, at most once a day, cached in the product's home folder; set
ACXELIN_NO_UPDATE_CHECK=1 to turn it off. Nothing is installed unless the archive carries a valid signature by the release key
that ships in this package (assets/release-key.pem)."""
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

API = "https://api.github.com"
REPO = "AcxelinQuantum/PQC"
OFF = "ACXELIN_NO_UPDATE_CHECK"
DAY = 86400
CACHE = "update-check.json"
KEY = Path(__file__).parent / "assets" / "release-key.pem"
LOOPBACK = {"127.0.0.1", "localhost", "::1"}
LINE = re.compile(r"([0-9a-f]{64}) [ *](.+)")


class Refused(Exception):
    """An update that was not installed, and why, in words for the customer."""


def version(text):
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", str(text or "").strip())
    return tuple(int(x) for x in m.groups()) if m else None


def newer(candidate, current):
    a, b = version(candidate), version(current)
    return bool(a and b and a > b)


def statement(name, sha512):
    """What the release key signs: the archive's name (so an older signed archive cannot pose as a newer one) and its SHA-512."""
    return f"acxelin release\n{name}\n{sha512}\n".encode()


def _url(url):
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname in LOOPBACK):
        raise Refused(f"refusing a download that is not over HTTPS: {url}")
    return url


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open(url, timeout):
    req = urllib.request.Request(_url(url), headers={"User-Agent": "acxelin", "Accept": "application/vnd.github+json"})
    return urllib.request.build_opener(_HttpsOnly).open(req, timeout=timeout)


def newest(prefix, api=None, repo=REPO, timeout=10):
    """The newest published release tagged `prefix`-vX.Y.Z: (version, release), or None."""
    with _open(f"{api or API}/repos/{repo}/releases?per_page=100", timeout) as r:
        releases = json.loads(r.read(4 << 20))
    found = []
    for rel in releases if isinstance(releases, list) else []:
        tag = str(rel.get("tag_name", ""))
        if tag.startswith(f"{prefix}-v") and not rel.get("draft") and not rel.get("prerelease") and version(tag[len(prefix) + 2:]):
            found.append((version(tag[len(prefix) + 2:]), tag[len(prefix) + 2:], rel))
    if not found:
        return None
    _, v, rel = max(found, key=lambda f: f[0])
    return v, rel


def check(home, prefix, current, now=None, api=None):
    """The newer version to offer, or None. Never raises and never asks GitHub more than once a day."""
    if os.environ.get(OFF, "").strip() not in ("", "0"):
        return None
    now = time.time() if now is None else now
    cache = Path(home) / CACHE
    try:
        seen = json.loads(cache.read_text(encoding="utf-8"))
        fresh = 0 <= now - float(seen["checked"]) < DAY
    except (OSError, ValueError, KeyError, TypeError):
        seen, fresh = {}, False
    latest = seen.get("latest") if fresh else None
    if not fresh:
        try:
            found = newest(prefix, api)
            latest = found[0] if found else None
        except Exception:  # noqa: BLE001 - offline, blocked or rate-limited: no notice, and no retry until tomorrow
            latest = None
        try:
            cache.parent.mkdir(parents=True, exist_ok=True)
            cache.write_text(json.dumps({"checked": now, "latest": latest}), encoding="utf-8")
        except OSError:
            pass
    return latest if newer(latest, current) else None


def release_key(path=None):
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    try:
        return load_pem_public_key(Path(path or KEY).read_bytes())
    except (OSError, ValueError):
        return None


def _download(url, dest, limit=2 << 30, timeout=60):
    sha256, sha512, size = hashlib.sha256(), hashlib.sha512(), 0
    with _open(url, timeout) as r, open(dest, "wb") as f:
        while chunk := r.read(1 << 20):
            size += len(chunk)
            if size > limit:
                raise Refused(f"{dest.name} is larger than any release should be; not installed")
            sha256.update(chunk)
            sha512.update(chunk)
            f.write(chunk)
    return sha256.hexdigest(), sha512.hexdigest()


def _small(url, limit=1 << 20):
    with _open(url, 30) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise Refused(f"{url} is too large")
    return data


def _extract(archive, folder):
    with tarfile.open(archive, "r:gz") as tar:
        for m in tar.getmembers():
            target = (folder / m.name).resolve()
            if not (m.isfile() or m.isdir()) or folder.resolve() not in target.parents:
                raise Refused(f"the archive holds {m.name!r}, which is not a plain file inside its folder; not installed")
        tar.extractall(folder, **({"filter": "data"} if hasattr(tarfile, "data_filter") else {}))


def matches(sums, base, top):
    """What VERIFY.md's verify_release.py would report for the folder `top` under `base`: files missing or changed, and files
    the list does not name."""
    base, problems, listed = Path(base).resolve(), [], set()
    for raw in sums.splitlines():
        m = LINE.fullmatch(raw.strip())
        if not m or not m.group(2).startswith(f"{top}/"):
            continue
        target = (base / m.group(2)).resolve()
        if base not in target.parents:
            problems.append(f"{m.group(2)}: outside the release folder")
            continue
        listed.add(target)
        if not target.is_file():
            problems.append(f"{m.group(2)}: missing")
        elif hashlib.sha256(target.read_bytes()).hexdigest() != m.group(1):
            problems.append(f"{m.group(2)}: does not match its checksum")
    if not listed:
        problems.append(f"SHA256SUMS lists nothing in {top}")
    problems += [f"{p.relative_to(base).as_posix()}: not listed in the checksums"
                 for p in sorted((base / top).rglob("*")) if p.is_file() and p.resolve() not in listed]
    return problems


def fetch(prefix, ver, release, folder, key=None, say=print):
    """Download the release's wheelhouse into `folder` and check it as VERIFY.md does, with Acxelin's signature in place of the
    build attestation; the release folder it holds, or Refused."""
    from cryptography.exceptions import InvalidSignature
    name = f"acxelin-{prefix}-{ver}-wheelhouse.tar.gz"
    assets = {a.get("name"): a.get("browser_download_url") for a in release.get("assets", [])}
    tag = release.get("tag_name", f"{prefix}-v{ver}")
    for needed in (name, f"{name}.sig", "SHA256SUMS"):
        if not assets.get(needed):
            raise Refused(f"the {tag} release has no {needed}, so it cannot be verified and is not installed. "
                          "Download its release folder and check it as its VERIFY.md says.")
    key = key or release_key()
    if key is None:
        raise Refused("this copy carries no Acxelin release key to check updates with. Download the release folder and check it "
                      "as its VERIFY.md says.")
    folder = Path(folder)
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    archive = folder / name
    say(f"Downloading {name}")
    sha256, sha512 = _download(assets[name], archive)
    try:
        key.verify(base64.b64decode(_small(assets[f"{name}.sig"]), validate=True), statement(name, sha512))
    except (InvalidSignature, ValueError):
        archive.unlink(missing_ok=True)
        raise Refused(f"{name} does not carry Acxelin's signature: it was changed after release, or did not come from Acxelin. "
                      "Nothing was installed; tell info@acxelinquantum.com where it came from.") from None
    sums = _small(assets["SHA256SUMS"]).decode("utf-8", "replace")
    if f"{sha256}  {name}" not in sums.splitlines() and f"{sha256} *{name}" not in sums.splitlines():
        raise Refused(f"{name} does not match the release's SHA256SUMS; nothing was installed")
    _extract(archive, folder)
    top = name.removesuffix(".tar.gz")
    problems = matches(sums, folder, top)
    if problems:
        raise Refused("the release folder does not match its checksums; nothing was installed: " + "; ".join(problems[:5]))
    say("Verified: Acxelin's ML-DSA-87 signature and every file's SHA-256 match.")
    return folder / top


def installed(folder_name):
    """True when this program runs from the environment the Acxelin installer made (…/Acxelin/<folder_name> or ~/.acxelin/<folder_name>)."""
    return not getattr(sys, "frozen", False) and sys.prefix != sys.base_prefix and Path(sys.prefix).name == folder_name


def install(release_folder, program):
    """Run the release folder's own installer for this install's location. On Windows it opens in its own window, since it
    closes this program to replace it; elsewhere it runs here. Returns the exit status (0 once the Windows window is open)."""
    env = {**os.environ, "ACXELIN_PREFIX": str(Path(sys.prefix).parent)}
    wrapper = shutil.which(program)
    if wrapper:
        env["ACXELIN_BIN"] = str(Path(wrapper).parent)
    env.pop("PYTHONPATH", None)
    env.pop("VIRTUAL_ENV", None)
    if os.name == "nt":
        subprocess.Popen(["cmd.exe", "/c", str(Path(release_folder) / "install.cmd")], env=env, cwd=release_folder,
                         creationflags=subprocess.CREATE_NEW_CONSOLE)
        return 0
    return subprocess.run(["sh", str(Path(release_folder) / "install.sh")], env=env, cwd=release_folder).returncode


def run(prefix, current, home, program, folder_name, check_only=False, yes=False, api=None, ask=input, say=print):
    """The `update` command: report, or confirm, download, verify and install. Returns the exit status."""
    try:
        found = newest(prefix, api)
    except Exception as e:  # noqa: BLE001 - the customer needs the reason, not a traceback
        say(f"Could not reach GitHub to look for updates ({type(e).__name__}). Offline? Use the release folder instead.")
        return 1
    try:
        Path(home).mkdir(parents=True, exist_ok=True)
        (Path(home) / CACHE).write_text(json.dumps({"checked": time.time(), "latest": found[0] if found else None}), encoding="utf-8")
    except OSError:
        pass
    if not found or not newer(found[0], current):
        say(f"{program} {current} is the newest release.")
        return 0
    ver, rel = found
    say(f"Update available: {program} {current} -> {ver}  ({rel.get('html_url', '')})")
    if check_only:
        return 0
    if not installed(folder_name):
        say("This copy was not installed by the Acxelin installer (a container, the desktop Setup or a development checkout): "
            "update it the way it was installed, or download the release folder.")
        return 1
    if not yes and ask(f"Update to {ver}? Its consoles and app close while it installs. [y/N] ").strip().lower() not in ("y", "yes"):
        say("Not updated.")
        return 1
    try:
        house = fetch(prefix, ver, rel, Path(home) / "updates", say=say)
    except Refused as e:
        say(str(e))
        return 2
    except OSError as e:
        say(f"The download failed ({type(e).__name__}); nothing was installed. Run the update again.")
        return 1
    status = install(house, program)
    if os.name == "nt":
        say("The installer opened in its own window and closes this program while it works.")
    return status


class Notice:
    """What a console shows: the newer version, if any (checked in the background, so start-up never waits), and how to get it."""

    def __init__(self, home, prefix, current, program, module, folder_name):
        self.home, self.prefix, self.current, self.program, self.module, self.folder_name = home, prefix, current, program, module, folder_name
        self.latest, self.started = None, False
        threading.Thread(target=self._look, daemon=True, name="update-check").start()

    def _look(self):
        self.latest = check(self.home, self.prefix, self.current)

    def status(self, _body=None):
        if not self.latest:
            return 200, {}
        return 200, {"latest": self.latest, "command": f"{self.program} update", "button": installed(self.folder_name)}

    def start(self, _body=None):
        if not (self.latest and installed(self.folder_name)):
            raise ValueError(f"run `{self.program} update` where this copy was installed")
        if self.started:
            return 200, {"message": "The update is already running."}
        self.started = True
        command = [sys.executable, "-m", self.module, "update", "--yes"]
        if os.name == "nt":
            subprocess.Popen(command, creationflags=subprocess.CREATE_NEW_CONSOLE)
            return 200, {"message": f"Updating to {self.latest} in a new window; this console closes while the installer runs. Open it again when it finishes."}
        log = Path(self.home) / "update.log"
        with open(log, "ab") as out:
            subprocess.Popen(command, stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
        return 200, {"message": f"Updating to {self.latest} in the background (log: {log}). Restart the console when it finishes."}
