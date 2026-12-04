import argparse
import atexit
import glob
import math
import os
import shutil
import sys
import tempfile
import warnings
from pathlib import Path

from cryptography.utils import CryptographyDeprecationWarning

from . import __version__, pacing, pipeline, report, image, inventory, compliance, remote, owners, workspace
from .rank import Horizon, TIERS
from .report import write_results
from .detectors import Scope, extra_test_paths



START = """Acxelin QReadiness: find the cryptography a quantum computer breaks, and what to migrate first.

Start here:
  acxelin-qreadiness scan PATH     find the cryptography in a repository, then open readiness-out/report.html
  acxelin-qreadiness console       scan repositories and endpoints from your browser
  acxelin-qreadiness grade HOST    grade a TLS or SSH endpoint from A to F
  acxelin-qreadiness doctor        check what this machine can scan
  acxelin-qreadiness --help        every command"""


def _github_link(path):
    """A GitHub repository address (https://, http:// or a bare github.com/...), not a local folder of that name."""
    from urllib.parse import urlsplit
    bare = "://" not in path
    if bare and Path(path).exists():
        return False
    u = urlsplit(("https://" + path) if bare else path)
    return u.scheme.lower() in ("https", "http") and (u.hostname or "") == "github.com" and len(u.path.strip("/")) > 0


def _rate(text):
    try:
        return pacing.profile(rate=float(text)).rate
    except ValueError:
        raise argparse.ArgumentTypeError("connections a second to one host: 0 or more, 0 for no limit") from None


def _workers(text):
    try:
        return pacing.profile(workers=int(text)).workers
    except ValueError:
        raise argparse.ArgumentTypeError("endpoints probed at once: a whole number, 1 or more") from None


def _timeout(text):
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError("timeout in seconds: a number greater than 0") from None
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError("timeout in seconds: a number greater than 0")
    return value


def pacing_flags(p, workers=True):
    p.add_argument("--rate", type=_rate, metavar="N", help="live probes: at most N new connections a second to any one host:port, one at a time (default 2; 0 for no limit)")
    if workers:
        p.add_argument("--workers", type=_workers, metavar="N", help="live probes: endpoints probed at once (default 4)")
    p.add_argument("--aggressive", action="store_true", help="live probes: no pacing and 16 endpoints at once, as before pacing was added; the burst can trip intrusion detection and loads the host")


def pacer_for(a, cfg, workers):
    """(profile, pacer) from the command line, then the settings file, then the gentle default."""
    first = lambda *xs: next((x for x in xs if x is not None), None)
    try:
        prof = pacing.profile(first(a.rate, cfg.get("rate")), first(getattr(a, "workers", None), cfg.get("workers")), a.aggressive or cfg.get("aggressive", False))
    except ValueError as e:
        sys.exit(f"acxelin-qreadiness: {e}")
    if workers is not None and first(getattr(a, "workers", None), cfg.get("workers")) is None:
        prof = prof._replace(workers=workers)
    return prof, pacing.Pacer(prof.rate)


def plain(e):
    """An error as a sentence: a missing file by its name, not [Errno 2]."""
    if isinstance(e, FileNotFoundError) and e.filename:
        return f"{e.filename} does not exist"
    if isinstance(e, OSError) and e.strerror:
        return f"{e.filename}: {e.strerror}" if e.filename else e.strerror
    return str(e)


def stop_cleanly():
    """SIGTERM (systemd, docker stop, a CI timeout) ends the run as Ctrl+C does, so downloaded and unpacked files are removed."""
    import signal
    try:
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    except (ValueError, OSError, AttributeError):
        pass  # not the main thread, or a platform without it


def main(argv=None):
    if Path(sys.argv[0]).stem == "acxelin-readiness":
        print("acxelin-readiness is now acxelin-qreadiness; the old name works through 1.x.", file=sys.stderr)
    stop_cleanly()
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)
    ap = argparse.ArgumentParser(prog="acxelin-qreadiness", description="Cryptographic inventory (CycloneDX 1.6 CBOM) and quantum migration planner")
    ap.add_argument("--version", action="version", version=f"acxelin-qreadiness {__version__}")
    sub = ap.add_subparsers(dest="cmd")
    s = sub.add_parser("scan", help="find the cryptography in a repository, and in live TLS and SSH endpoints, and rank what to fix first")
    s.add_argument("path", nargs="?", default=None, help="folder to scan, a GitHub link (https://github.com/owner/repo; GITHUB_TOKEN for private ones), or a container image saved with `docker save` or as an OCI archive (default: current folder, or none if only --tls/--ssh are given)")
    s.add_argument("--tls", action="append", default=[], metavar="HOST:PORT", help="probe a live TLS endpoint, including which key-exchange groups it accepts (repeatable)")
    s.add_argument("--ssh", action="append", default=[], metavar="HOST[:PORT]", help="read a live SSH server's algorithm lists (repeatable)")
    s.add_argument("--pcap", action="append", default=[], metavar="FILE",
                   help="read TLS and SSH handshakes from a packet capture (.pcap or .pcapng): what clients and servers actually negotiated (repeatable)")
    s.add_argument("--aws", action="append", default=[], metavar="REGION",
                   help="read the KMS keys and ACM certificates of this AWS region with your AWS credentials, list and describe only (repeatable; needs the aws extra)")
    s.add_argument("--changed-since", metavar="GIT_REF", help="scan only files changed since this git ref (and uncommitted ones): fast CI checks on a pull request")
    s.add_argument("--baseline", metavar="CBOM", help="previous cbom.json; report what is new and gate CI only on new findings")
    s.add_argument("-o", "--out", default="readiness-out")
    s.add_argument("--name", help="project name for the CBOM")
    s.add_argument("--config", metavar="FILE", help="settings file (default: .acxelin-readiness.toml in the scanned folder, if present)")
    s.add_argument("--exclude", action="append", default=[], metavar="PATTERN",
                   help="leave out matching files and folders: a name glob (generated, *.min.js) or a path glob from the root (docs/old/*); repeatable")
    s.add_argument("--test-path", action="append", default=[], metavar="PATTERN",
                   help="also treat matching paths as test code, which lowers a finding's priority and never hides it: a name glob "
                        "(benches, *_it.py) or a path glob from the root (qa/load/*); repeatable. Folders named test, tests, __tests__ and spec always count")
    s.add_argument("--shelf-life", type=float, help="years the protected data must stay secret (default 10)")
    s.add_argument("--migration", type=float, help="years your migration will take (default 5); with --shelf-life, a finding is high when "
                                                    "the two add up to more than the years left until --crqc-year")
    s.add_argument("--crqc-year", type=int, metavar="YEAR", help="assumed year a quantum computer able to break today's public-key cryptography exists (default 2035)")
    s.add_argument("--threshold", type=float, help="verify confidence needed to accept a finding (default 0.6)")
    s.add_argument("--include-vendor", action="store_true", help="also scan vendor/, node_modules/ and similar")
    s.add_argument("--fail-on", choices=TIERS[:-1], help="exit 2 if any finding is at this tier or worse (for CI)")
    s.add_argument("--policy", action="append", default=[], choices=compliance.PROFILES, metavar="PROFILE",
                   help=f"check against a published transition standard (repeatable): {', '.join(compliance.PROFILES)}; own rules go in [policy] in .acxelin-readiness.toml")
    s.add_argument("--as-of", type=int, metavar="YEAR", help="judge policy deadlines as of this year (default: this year)")
    s.add_argument("--fail-on-policy", action="store_true", help="exit 2 if any policy rule is already broken (deadline passed or none)")
    s.add_argument("--owners", metavar="CSV", help="CMDB export with path and owner columns; a keep secret (years) column sets how long each path's data must stay secret")
    s.add_argument("-q", "--quiet", action="store_true")
    s.add_argument("-v", "--verbose", action="store_true", help="also show how the scan decided: detections made, checked, held back and ranked")
    pacing_flags(s)
    w = sub.add_parser("watch", help="scan again on a schedule and say what appeared or disappeared since the last scan")
    w.add_argument("path", nargs="?", default=".", help="folder or GitHub link to scan; pass --config FILE to also probe endpoints or AWS regions from a settings file")
    w.add_argument("-o", "--out", default="readiness-watch", help="results of the latest scan, and changes.json")
    w.add_argument("--every", type=float, default=24, metavar="HOURS", help="hours between scans (default 24)")
    w.add_argument("--once", action="store_true", help="scan once and stop, for cron, a systemd timer or Windows Task Scheduler")
    w.add_argument("--on-change", metavar="COMMAND", help="run this when something appeared or disappeared; ACXELIN_READINESS_CHANGES names changes.json")
    w.add_argument("--config", metavar="FILE", help="settings file for the scans")
    w.add_argument("--home", metavar="DIR", help="the console's folder, where each run is recorded for its Overview (default: ~/.acxelin-readiness)")
    pacing_flags(w)
    m = sub.add_parser("merge", help="merge the CBOMs of many systems into one organisation inventory and dashboard")
    m.add_argument("cboms", nargs="+", metavar="CBOM", help="cbom.json files, or folders searched for them (other tools' CBOMs work too)")
    m.add_argument("--name", default="Organisation", help="organisation name for the inventory")
    m.add_argument("-o", "--out", default="inventory")
    m.add_argument("--fail-on", choices=TIERS[:-1], help="exit 2 if any system has an asset at this tier or worse")
    m.add_argument("--history", metavar="FILE", help="JSON-lines file of earlier runs: this run is added and the dashboard charts readiness over time")
    m.add_argument("-q", "--quiet", action="store_true")
    g = sub.add_parser("grade", help="grade TLS and SSH endpoints A to F for post-quantum key exchange, with their certificates")
    g.add_argument("targets", nargs="+", help="host (port 443), host:port, ssh://host (port 22), or .txt files with one per line")
    g.add_argument("--json", metavar="FILE")
    g.add_argument("--html", metavar="FILE")
    pacing_flags(g)
    g.add_argument("--config", metavar="FILE", help="settings file: rate, workers and aggressive apply")
    g.add_argument("--timeout", type=_timeout, default=8.0)
    r = sub.add_parser("report", help="compliance evidence: NIST IR 8547 and CNSA 2.0 status of certificates, endpoints and CBOMs")
    r.add_argument("--certs", metavar="DIR", help="a folder of PEM certificates")
    r.add_argument("--targets", nargs="+", metavar="TARGET", help="endpoints to grade now: host, host:port, ssh://host, or .txt files with one per line")
    r.add_argument("--cbom", action="append", default=[], metavar="PATH", help="a scan's output folder or any cbom.json (repeatable): code, or another product's exported inventory")
    r.add_argument("-o", "--out", default="readiness-report")
    r.add_argument("--timeout", type=_timeout, default=8.0)
    r.add_argument("--config", metavar="FILE", help="settings file: rate, workers and aggressive apply")
    pacing_flags(r)
    sub.add_parser("doctor", help="check what this machine can scan")
    u = sub.add_parser("update", help="install the newest release, after checking Acxelin's signature on it; --check only says whether there is one")
    u.add_argument("--check", action="store_true", help="only say whether a newer release exists")
    u.add_argument("--yes", action="store_true", help="do not ask before installing")
    k = sub.add_parser("console", help="open the console in your browser; `console link` prints a fresh launch address for a console already running")
    k.add_argument("action", nargs="?", choices=["link"])
    k.add_argument("--port", type=int, default=8900)
    k.add_argument("--home", metavar="DIR", help="where the console keeps its settings, workspace and token (default: ~/.acxelin-readiness)")
    k.add_argument("--container", action="store_true", help="inside a container: listen on every interface so a published port reaches it (publish it to 127.0.0.1 only)")
    k.add_argument("--no-browser", action="store_true", help="do not open a browser; print the launch address instead")
    mcp = sub.add_parser("mcp", help="serve the local QReadiness workspace over MCP stdio")
    mcp.add_argument("--home", metavar="DIR", help="use the same workspace directory as the console")
    mcp.add_argument("--endpoint", action="append", default=[], metavar="ID=TLS_HOST[:PORT]", help="allow grade for one TLS endpoint")
    mcp_https = sub.add_parser("mcp-https", help="serve saved QReadiness evidence through local HTTPS and external OAuth")
    mcp_https.add_argument("--remote-config", type=Path, required=True)
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        raise SystemExit(1 if e.code == 2 else e.code)
    if not a.cmd:
        print(START)
        return 0

    if a.cmd == "merge":
        return merge(a)
    if a.cmd == "watch":
        return watch(a)
    if a.cmd == "grade":
        return grade(a)
    if a.cmd == "report":
        return report_command(a)
    if a.cmd == "doctor":
        return doctor()
    if a.cmd == "update":
        from acxelin_core import update
        home = Path(os.environ.get("ACXELIN_READINESS_HOME") or Path.home() / ".acxelin-readiness").expanduser()
        return update.run("qreadiness", __version__, home, "acxelin-qreadiness", "readiness", a.check, a.yes)
    if a.cmd == "console":
        return console(a)
    if a.cmd in {"mcp", "mcp-https"}:
        from . import readiness_mcp

        try:
            if a.cmd == "mcp-https":
                return readiness_mcp.remote(a.remote_config)
            return readiness_mcp.run(Path(a.home or os.environ.get("ACXELIN_READINESS_HOME") or Path.home() / ".acxelin-readiness").expanduser(), a.endpoint)
        except ModuleNotFoundError as error:
            if (error.name or "").split(".")[0] in {"mcp", "starlette", "uvicorn"}:
                sys.exit("The MCP server is not installed here: run the QReadiness installer again, which includes it.")
            raise
        except ValueError as error:
            sys.exit(str(error))
        except OSError as error:
            sys.exit(f"QReadiness could not load the MCP configuration or open the interface ({plain(error)}).")

    link = bool(a.path) and _github_link(a.path)
    cfg = settings(a.config, None if link or a.path is None and (a.tls or a.ssh or a.pcap or a.aws) else Path(a.path or "."))  # a downloaded repository's settings are not trusted
    a.exclude = cfg.get("exclude", []) + a.exclude
    a.test_path = cfg.get("test_paths", []) + a.test_path
    a.tls = cfg.get("tls", []) + a.tls
    a.ssh = cfg.get("ssh", []) + a.ssh
    a.aws = cfg.get("aws", []) + a.aws
    a.include_vendor = a.include_vendor or cfg.get("include_vendor", False)
    for k, default in (("shelf_life", 10), ("migration", 5), ("crqc_year", 2035), ("threshold", 0.6), ("fail_on", None), ("name", None)):
        if getattr(a, k) is None:
            setattr(a, k, cfg.get(k, default))
    for k, flag in (("shelf_life", "--shelf-life"), ("migration", "--migration")):
        if not math.isfinite(getattr(a, k)) or getattr(a, k) < 0:
            sys.exit(f"acxelin-qreadiness: {flag} must be 0 or more")
    if not math.isfinite(a.threshold) or not 0 <= a.threshold <= 1:
        sys.exit("acxelin-qreadiness: --threshold must be between 0 and 1")
    if a.tls or a.ssh:
        from . import endpoints
        try:
            for t in a.tls:
                endpoints.endpoint(t)
            for t in a.ssh:
                endpoints.endpoint(t if t.startswith("ssh://") else f"ssh://{t}")
        except ValueError as e:
            sys.exit(f"acxelin-qreadiness: {e}")
    policy = dict(cfg.get("policy", {}))
    problems = compliance.check(policy)
    if problems:
        sys.exit("acxelin-qreadiness: " + "; ".join(problems))
    policy["profiles"] = list(dict.fromkeys(policy.get("profiles", []) + a.policy))
    if a.as_of:
        policy["as_of"] = a.as_of
    a.fail_on_policy = a.fail_on_policy or policy.get("fail", False)
    if a.fail_on is not None and a.fail_on not in TIERS[:-1]:
        sys.exit(f"acxelin-qreadiness: fail_on must be one of {', '.join(TIERS[:-1])}")
    targets_only = a.path is None and (a.tls or a.ssh or a.pcap or a.aws)
    aws_session = None
    if a.aws:
        from .detectors import aws
        try:
            aws_session = aws.session()
        except ValueError as e:
            sys.exit(f"acxelin-qreadiness: {e}")
    if link:
        try:
            owner, repo, _ = remote.parse(a.path)
            downloaded = Path(tempfile.mkdtemp(prefix="readiness-github-"))
            atexit.register(shutil.rmtree, downloaded, True)  # also when a later check exits early: it may hold private code
            root = remote.fetch(a.path, downloaded / repo, token=os.environ.get("GITHUB_TOKEN"))
        except ValueError as e:
            sys.exit(f"acxelin-qreadiness: {e}")
        a.name = a.name or f"{owner}/{repo}"
    else:
        downloaded = None
        root = Path(tempfile.mkdtemp()) if targets_only else Path(a.path or ".").resolve()
        if targets_only:
            atexit.register(shutil.rmtree, root, True)
    if not root.exists():
        sys.exit(f"acxelin-qreadiness: {a.path} does not exist")
    name = a.name or ((a.tls + a.ssh + [Path(p).name for p in a.pcap] + [f"aws-{r}" for r in a.aws])[0] if targets_only else root.name)
    if a.baseline:
        try:
            pipeline.load_baseline(a.baseline)
        except (OSError, ValueError, AttributeError) as e:
            sys.exit(f"acxelin-qreadiness: cannot read the baseline {a.baseline}: {e}")
    out = Path(a.out)
    try:
        out.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        sys.exit(f"acxelin-qreadiness: cannot write to {out}: {e}")
    try:  # an earlier run's results in the scanned folder are not part of the project
        a.exclude.append("/" + glob.escape(out.resolve().relative_to(root.resolve()).as_posix()))
    except ValueError:
        pass
    only = changed_files(root, a.changed_since) if a.changed_since else None
    unpacked, notes = None, []
    if image.is_image(root):
        unpacked = Path(tempfile.mkdtemp(prefix="readiness-image-"))
        atexit.register(shutil.rmtree, unpacked, True)
        try:
            notes = image.unpack(root, unpacked)
        except (OSError, ValueError, KeyError, IndexError, TypeError, EOFError) as e:
            sys.exit(f"acxelin-qreadiness: {root.name} could not be read as a container image ({e.__class__.__name__}); save it again with docker save")
        name = a.name or root.name.split(".")[0]
    try:
        cmdb = owners.from_csv(owners.decode(Path(a.owners).read_bytes())) if a.owners else []
    except (OSError, ValueError) as e:
        sys.exit(f"acxelin-qreadiness: --owners: {plain(e)}")
    h = Horizon(a.shelf_life, a.migration, a.crqc_year, owners.secrets(cmdb))
    prof, pacer = pacer_for(a, cfg, 1)  # endpoints are probed one after another unless asked
    if (a.tls or a.ssh) and not a.quiet:
        print(pacing.announce(pacer), file=sys.stderr)
    try:
        r = pipeline.run(unpacked or root, name, a.tls, h, a.threshold, Scope(a.include_vendor, tuple(a.exclude), only, tests=tuple(a.test_path)), a.ssh, a.baseline, a.pcap,
                         aws=a.aws, aws_session=aws_session, pacer=pacer, workers=prof.workers)
    finally:
        for folder in (unpacked, downloaded):
            if folder:
                shutil.rmtree(folder, ignore_errors=True)
    r.notes[:0] = notes
    if pacer.opened and not a.quiet:
        print(pacer.summary(), file=sys.stderr)
    if only is not None:
        r.notes.insert(0, f"incremental scan: {len(only)} file(s) changed since {a.changed_since}; the rest of the repository was not read")
    if any(policy.get(k) for k in ("profiles", "forbid", "min_bits", "require_hybrid")):
        r.compliance = compliance.evaluate(r.assets, r.endpoints, policy)
    try:
        with extra_test_paths(a.test_path):  # the report's examples skip test code by the same rule as the scan
            write_results(out, name, r)
    except OSError as e:
        sys.exit(f"acxelin-qreadiness: cannot write to {out}: {e}")
    if not a.quiet:
        print(report.terminal(r, a.verbose))
        print(f"\nwrote {out / 'cbom.json'}, {out / 'report.html'}, {out / 'readiness.sarif'}, {out / 'findings.json'}, {out / 'relationships.json'}")
    if a.fail_on_policy and r.compliance and not r.compliance["passed"]:
        print(f"\nfailing: {r.compliance['overdue']} policy rule(s) already broken", file=sys.stderr if a.quiet else sys.stdout)
        sys.exit(2)
    if a.fail_on:
        bad = TIERS[:TIERS.index(a.fail_on) + 1]
        hits = [x for x in r.assets if x.tier in bad and (x.new_files or not a.baseline)]
        if hits:
            print(f"\nfailing: {len(hits)} finding(s) at {a.fail_on} or worse" + (" introduced since the baseline" if a.baseline else ""),
                  file=sys.stderr if a.quiet else sys.stdout)
            sys.exit(2)
    return 0


def watch(a):
    import json
    import shlex
    import subprocess
    import time
    from acxelin_core.files import write
    if not a.once and not 0 < a.every <= 24 * 366:
        sys.exit("acxelin-qreadiness: --every takes hours between scans, more than 0")
    out = Path(a.out)
    bom, changes = out / "cbom.json", out / "changes.json"
    try:
        while True:
            try:
                before = pipeline.load_baseline(bom) if bom.exists() else None
            except (OSError, ValueError, AttributeError) as e:
                sys.exit(f"acxelin-qreadiness: cannot read previous {bom}: {plain(e)}; remove or fix it before watching again")
            try:
                main(["scan", a.path, "-o", str(out), "-q"] + (["--config", a.config] if a.config else []) + (["--rate", str(a.rate)] if a.rate is not None else [])
                     + (["--workers", str(a.workers)] if a.workers is not None else []) + (["--aggressive"] if a.aggressive else []))
            except SystemExit as e:
                if e.code != 2:  # 2 is fail_on in the settings: the scan finished
                    raise
            after = pipeline.load_baseline(bom)
            new, gone = (sorted(after - before), sorted(before - after)) if before is not None else ([], [])
            run = {"finished": time.time(), "first": before is None, "new": new, "gone": gone}
            write(changes, json.dumps(run, indent=2).encode("utf-8"))
            record(Path(a.home or os.environ.get("ACXELIN_READINESS_HOME") or Path.home() / ".acxelin-readiness"),
                   run | {"path": a.path, "out": str(out.resolve()), "new": new[:20], "gone": gone[:20], "new_count": len(new), "gone_count": len(gone)})
            print(f"{time.strftime('%Y-%m-%d %H:%M')}: " + ("first scan; later scans report changes against it" if before is None else
                  f"{len(new)} new and {len(gone)} gone since the last scan" + "".join(f"\n  new: {n} at {p}" for n, p in new[:20])
                  + "".join(f"\n  gone: {n} at {p}" for n, p in gone[:20])))
            if (new or gone) and a.on_change:
                try:
                    subprocess.run(a.on_change if os.name == "nt" else shlex.split(a.on_change), env=os.environ | {"ACXELIN_READINESS_CHANGES": str(changes)}, check=False)
                except OSError as e:
                    print(f"acxelin-qreadiness: could not run {a.on_change!r}: {e}; still watching", file=sys.stderr)
            if a.once:
                return 0
            time.sleep(a.every * 3600)
    except KeyboardInterrupt:
        return 0


def record(home, run):
    """Add a scheduled scan to the console's list (the last 100); a console folder that cannot be written is only reported."""
    import json
    from acxelin_core.files import write
    try:
        runs = json.loads((home / "watch.json").read_text(encoding="utf-8")) if (home / "watch.json").exists() else []
        write(home / "watch.json", json.dumps((runs if isinstance(runs, list) else [])[-99:] + [run]).encode(), secret=True)
    except (OSError, ValueError) as e:
        print(f"acxelin-qreadiness: this run is not in the console's list ({home}: {e})", file=sys.stderr)


def changed_files(root, ref):
    """Paths changed since `ref` plus uncommitted and untracked ones, relative to `root`, from git. Only git commands that never
    start a program the repository's own settings name (fsmonitor, filters, external diff) are used: the commit-to-commit diff,
    the index and the untracked list. Whether a tracked file changed on disk is decided here, by hashing it as git would."""
    import hashlib
    import subprocess
    if not ref or ref.startswith("-"):
        sys.exit(f"acxelin-qreadiness: --changed-since needs a git ref such as main or HEAD~1, not {ref!r}")
    env = os.environ | {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_OPTIONAL_LOCKS": "0"}
    safe = ["-c", "core.fsmonitor=false", "-c", "core.quotePath=false", "-c", "core.untrackedCache=false"]
    git = lambda *args: subprocess.run(["git", "-C", str(root), *safe, *args], capture_output=True, check=True, env=env).stdout.decode("utf-8", "surrogateescape")
    run = lambda *args: [n for n in git(*args).split("\0") if n]  # -z: names exactly as stored, never quoted or split at newlines
    try:
        top = Path(git("rev-parse", "--show-toplevel").strip())
        git("rev-parse", "--verify", "--quiet", "--end-of-options", ref + "^{commit}")
        names = run("diff", "--cached", "--no-ext-diff", "--no-textconv", "--name-only", "-z", "--end-of-options", ref)  # the index against `ref`
        names += run("ls-files", "-z", "--others", "--exclude-standard", "--full-name")
        for entry in run("ls-files", "-z", "--stage", "--full-name"):
            info, _, name = entry.partition("\t")
            mode, oid = info.split()[:2]
            if mode == "160000":
                continue  # a submodule
            try:
                data = (os.readlink(top / name).encode("utf-8", "surrogateescape") if mode == "120000" else (top / name).read_bytes())
            except OSError:
                names.append(name)  # deleted
                continue
            digest = hashlib.sha256 if len(oid) == 64 else hashlib.sha1
            same = lambda body: digest(b"blob %d\0" % len(body) + body).hexdigest() == oid
            if not (same(data) or (mode != "120000" and b"\r\n" in data and same(data.replace(b"\r\n", b"\n")))):  # core.autocrlf keeps LF in the index
                names.append(name)
    except (OSError, subprocess.CalledProcessError, IndexError, ValueError) as err:
        sys.exit(f"acxelin-qreadiness: --changed-since needs a git repository and a valid ref ({err})")
    out = set()
    for n in names:
        try:
            out.add((top / n).resolve().relative_to(Path(root).resolve()).as_posix())
        except ValueError:
            continue
    return frozenset(out)


def merge(a):
    out = Path(a.out).resolve()
    files = [f for f in inventory.cbom_files(a.cboms) if not f.resolve().is_relative_to(out)]  # never this command's own earlier output
    if not files:
        sys.exit("acxelin-qreadiness: no cbom.json found in " + ", ".join(a.cboms))
    try:
        systems = inventory.run(files, a.name, a.out, a.history)
    except (OSError, ValueError) as err:
        sys.exit(f"acxelin-qreadiness: cannot merge: {err}")
    if not a.quiet:
        print(inventory.terminal(a.name, systems))
        print(f"\nwrote {Path(a.out) / 'inventory.html'}, {Path(a.out) / 'inventory.json'}, {Path(a.out) / 'cbom.json'}")
    if a.fail_on:
        bad = TIERS[:TIERS.index(a.fail_on) + 1]
        if any(s["readiness"]["worst"] in bad for s in systems):
            sys.exit(2)
    return 0


def settings(path, root):
    """Settings from --config, or from .acxelin-readiness.toml in the scanned folder. Keys are the long option names with underscores."""
    f = Path(path) if path else root / ".acxelin-readiness.toml" if root and root.is_dir() else None
    if not path and f is not None:
        old = root / ".wolfpack.toml"
        if old.exists() and f.exists():
            print(f"acxelin-qreadiness: {old} ignored: {f} is used (.wolfpack.toml is the old name)", file=sys.stderr)
        elif old.exists():
            print(f"acxelin-qreadiness: {old}: .wolfpack.toml is the old name; rename it to .acxelin-readiness.toml", file=sys.stderr)
            f = old
    if f is None or (not path and not f.exists()):
        return {}
    try:
        cfg = workspace.read_settings(f)
    except ValueError as e:
        sys.exit(f"acxelin-qreadiness: {e}")
    reach = [k for k in ("tls", "ssh", "aws") if cfg.get(k)] if not path else []
    if reach:  # a repository someone else wrote must not choose the hosts and AWS regions this machine connects to
        print(f"acxelin-qreadiness: {f}: {', '.join(reach)} not used from a scanned folder's settings; run with --config {f} to use them",
              file=sys.stderr)
    return {k: v for k, v in cfg.items() if k not in reach}


def grade(a):
    from . import endpoints
    try:
        targets = endpoints.load_targets(a.targets)
    except (OSError, ValueError) as e:
        sys.exit(f"acxelin-qreadiness: {plain(e)}")
    if not targets:
        sys.exit("acxelin-qreadiness: no targets: give host, host:port, ssh://host, or a .txt file with one per line")
    prof, pacer = pacer_for(a, settings(a.config, None), None)
    print(pacing.announce(pacer), file=sys.stderr)
    results = endpoints.scan(targets, prof, a.timeout, pacer)
    if pacer.opened:
        print(pacer.summary(), file=sys.stderr)
    for r in results:
        print(f"{r.get('grade', 'F')}  {r.get('target', '?')}  {r.get('error') or r.get('negotiated') or ''}")
        for line in (r.get("note"), endpoints.unverified(r)):
            if line:
                print(f"   {line}")
    for path, text in ((a.json, endpoints.to_json), (a.html, endpoints.report_html)):
        if path:
            try:
                Path(path).write_text(text(results), encoding="utf-8")
            except OSError as e:
                sys.exit(f"acxelin-qreadiness: cannot write {path}: {e.strerror or e}")
    down = sum(r.get("grade") == "F" for r in results)
    if down:  # exit 3, so a script does not read an unreachable host as graded
        print(f"acxelin-qreadiness: {down} of {len(results)} endpoints could not be reached or graded (exit status 3)", file=sys.stderr)
        return 3
    return 0


def doctor():
    import importlib.util
    from acxelin_core import openssl
    print(f"acxelin-qreadiness {__version__}")
    reason = openssl.available()
    print(f"full TLS handshakes (OpenSSL 3.5+): {'available' if reason is None else 'not available: ' + reason}")
    print("  without them, grades and group acceptance still work; certificates of post-quantum-only endpoints are reported as not observed")
    try:
        import tree_sitter  # noqa: F401
        print("JavaScript, TypeScript, Java and Go relationships: available")
    except ImportError:
        print('JavaScript, TypeScript, Java and Go relationships: not available: run the QReadiness installer again, which includes them')
    print(f"AWS KMS and ACM scanning (boto3): {'available' if importlib.util.find_spec('boto3') else 'not available: run the QReadiness installer again, which includes it'}")
    hosted = all(importlib.util.find_spec(m) for m in ("mcp", "starlette", "uvicorn"))
    print(f"customer-hosted MCP over HTTPS: {'available' if hosted else 'not available: run the QReadiness installer again, which includes it'}")
    return 0


def console(a):
    from . import console as page
    home = Path(a.home or os.environ.get("ACXELIN_READINESS_HOME") or Path.home() / ".acxelin-readiness")
    if a.action == "link":
        from acxelin_core import console as core
        try:
            if core.link_running(a.port, home) is None:
                print("acxelin-qreadiness: console link prints only to a terminal; run it in an interactive session", file=sys.stderr)
        except (OSError, ValueError) as e:
            sys.exit(f"acxelin-qreadiness: no console is running on port {a.port} ({e}); start one with `acxelin-qreadiness console`")
        return 0
    return page.run(home, a.port, open_browser=not a.no_browser and not a.container, host="0.0.0.0" if a.container else "127.0.0.1")


def report_command(a):
    from . import endpoints, evidence
    if not (a.certs or a.targets or a.cbom):
        sys.exit("acxelin-qreadiness: nothing to report on: pass --certs, --targets or --cbom")
    rows = []
    try:
        if a.certs:
            rows += evidence.certificates(a.certs)
        if a.targets:
            targets = endpoints.load_targets(a.targets)
            if not targets:
                sys.exit("acxelin-qreadiness: no targets in --targets: give host, host:port, ssh://host, or a .txt file with one per line")
            prof, pacer = pacer_for(a, settings(a.config, None), None)
            print(pacing.announce(pacer), file=sys.stderr)
            rows += evidence.endpoints(endpoints.scan(targets, prof, a.timeout, pacer))
            if pacer.opened:
                print(pacer.summary(), file=sys.stderr)
        for source in a.cbom:
            rows += evidence.code(source)
    except (OSError, ValueError) as e:
        sys.exit(f"acxelin-qreadiness: {plain(e)}")
    rep = evidence.report(rows)
    out = Path(a.out)
    try:
        out.mkdir(parents=True, exist_ok=True)
        (out / "report.html").write_text(evidence.to_html(rep), encoding="utf-8")
        (out / "assessment.json").write_text(evidence.to_json(rep), encoding="utf-8")
        (out / "assessment.csv").write_text(evidence.to_csv(rep), encoding="utf-8")
    except OSError as e:
        sys.exit(f"acxelin-qreadiness: cannot write to {out}: {e.strerror or e}")
    first = [r for r in rows if r["status"] == "action"]
    print(f"{rep['assets']} assets: " + ", ".join(f"{n} {evidence.STATUS[s]}" for s, n in rep["status"].items() if n))
    for r in first[:5]:
        print(f"  do first: {r['name']}: {r['detail']}")
    if len(first) > 5:
        print(f"  ({len(first) - 5} more: see the report)")
    print(f"Report: {out / 'report.html'} (open it in a browser); assessment.json and assessment.csv hold the evidence")
    return 0
