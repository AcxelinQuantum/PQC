"""Found in the deep review of QReadiness 2.1.0: links the walker followed, files that block a read, patterns that take forever,
damaged inputs that ended in a traceback and CBOMs that were not valid CycloneDX."""
import gzip
import io
import json
import os
import stat
import sys
import tarfile
import time
from pathlib import Path

import pytest

from acxelin_readiness import cbom, cli, owners, remote, workspace
from acxelin_readiness.detectors import iter_files
from test_cbom_schema import problems


def junction(target, at):
    """A junction on Windows (no privilege needed), a symbolic link elsewhere; None when this system allows neither."""
    try:
        if sys.platform == "win32":
            import _winapi
            _winapi.CreateJunction(str(target), str(at))
        else:
            os.symlink(target, at, target_is_directory=True)
        return at
    except (OSError, ImportError, AttributeError):
        return None


def test_the_scan_follows_no_junction_out_of_the_folder_or_round_a_loop(tmp_path):
    root, outside = tmp_path / "repo", tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (root / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    (outside / "private.py").write_text("import hashlib\nhashlib.sha1(b'x')\n")
    if not (junction(outside, root / "linked") and junction(root, root / "loop")):
        pytest.skip("this system can create neither junctions nor symbolic links")
    assert [p.relative_to(root).as_posix() for p in iter_files(root)] == ["app.py"]


def test_a_named_pipe_or_device_in_the_folder_is_never_opened(tmp_path, monkeypatch):
    """Reading a FIFO waits for a writer for ever and a device never ends; only regular files are read."""
    (tmp_path / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    (tmp_path / "pipe").write_text("")
    real = Path.stat

    def as_fifo(self, *args, **kwargs):
        st = real(self, *args, **kwargs)
        return os.stat_result((stat.S_IFIFO | 0o644, *tuple(st)[1:])) if self.name == "pipe" else st
    monkeypatch.setattr(Path, "stat", as_fifo)
    assert [p.name for p in iter_files(tmp_path)] == ["app.py"]


@pytest.mark.parametrize("pattern", ["/".join(["**"] * 9) + "/zzz", "/".join(["**/a"] * 11) + "/zzz", "**".join("a" * 14) + "zzz"])
def test_an_owner_pattern_from_the_repository_is_matched_in_linear_time(pattern):
    """CODEOWNERS comes from the scanned repository: a pattern built to backtrack must not hang the console's view."""
    path = "/".join(["a"] * 25) + "/x.py"
    start = time.monotonic()
    assert owners.match([(pattern, "@x")], path) is None
    assert time.monotonic() - start < 1


def tarball(members, compress=False):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data in members:
            info = tarfile.TarInfo(name)
            if data is None:
                info.type = tarfile.DIRTYPE
                t.addfile(info)
            else:
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
    return gzip.compress(buf.getvalue()) if compress else buf.getvalue()


FULL = tarball([(f"f{i}.txt", b"x" * 5000 + str(i).encode()) for i in range(200)], compress=True)


@pytest.mark.parametrize("name,data", [
    ("cut.tar.gz", FULL[:len(FULL) // 2]),
    ("odd.tar", tarball([("manifest.json", None), ("app.py", b"import hashlib\nhashlib.md5(b'x')\n")])),
])
def test_a_damaged_or_odd_archive_is_scanned_as_a_file_without_a_traceback(tmp_path, name, data):
    (tmp_path / name).write_bytes(data)
    assert cli.main(["scan", str(tmp_path / name), "-o", str(tmp_path / "out"), "-q"]) == 0


def cbom_with(**component):
    return {"bomFormat": "CycloneDX", "components": [{"type": "cryptographic-asset", "name": "RSA-2048", "cryptoProperties": {"assetType": "algorithm"}} | component]}


@pytest.mark.parametrize("doc", [
    cbom_with(properties=[{"name": ["acxelin:tier"], "value": "high"}]),
    cbom_with(properties=5),
    cbom_with(evidence=[1]),
    cbom_with(evidence={"occurrences": 3}),
    {"bomFormat": "CycloneDX", "metadata": [1], "components": []},
    {"bomFormat": "CycloneDX", "metadata": {"component": ["billing"]}, "components": []},
])
def test_other_tools_cboms_are_read_by_merge_report_and_import_without_a_traceback(tmp_path, doc):
    f = tmp_path / "other.json"
    f.write_text(json.dumps(doc))
    assert cli.main(["merge", str(f), "-o", str(tmp_path / "inv"), "-q"]) == 0
    assert cli.main(["report", "--cbom", str(f), "-o", str(tmp_path / "rep")]) == 0
    assert workspace.imported(f, "other")["project"] == "other"


def test_an_owners_csv_with_an_oversized_cell_is_a_message(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "owners.csv").write_text('path,owner\nsrc/,"' + "x" * 200_000 + '"\n')
    with pytest.raises(SystemExit) as e:
        cli.main(["scan", str(tmp_path / "src"), "--owners", str(tmp_path / "owners.csv"), "-o", str(tmp_path / "out"), "-q"])
    assert "--owners" in str(e.value)


def test_an_endpoint_probed_twice_is_one_service_in_a_valid_cbom():
    """scan --tls host --tls host:443, or a host in the settings file and on the command line, probes it twice."""
    ep = {"target": "tls://api.example.com:443", "kind": "tls", "version": "TLSv1.3", "preferred_group": "X25519MLKEM768", "pq_groups": ["X25519MLKEM768"]}
    bom = cbom.build("svc", [], [], [], [ep, dict(ep)])
    assert [s["bom-ref"] for s in bom["services"]] == ["svc/tls://api.example.com:443"]
    assert problems(bom) == []


@pytest.mark.parametrize("url", ["https://GitHub.com/acme/demo", "GitHub.com/acme/demo"])
def test_a_github_link_is_read_whatever_the_case_of_its_host(url):
    """The command line already takes such a link as GitHub's; the download refused it as not a GitHub link."""
    assert cli._github_link(url) and remote.parse(url) == ("acme", "demo", None)


def test_the_console_leaves_out_only_its_own_files_not_every_file_of_that_name(tmp_path):
    root = tmp_path / "repo"
    (root / "sub").mkdir(parents=True)
    for f in (root / "app.py", root / "sub" / "app.py"):
        f.write_text("import hashlib\nhashlib.md5(b'x')\n")
    found = workspace.scan(root, exclude=[root / "app.py"])
    assert {f for a in found["assets"] for f, _ in a["locations"]} == {"sub/app.py"}
