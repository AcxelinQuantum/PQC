import re
import sys
import tomllib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from release_check import FOLDERS, check, parse_tag  # noqa: E402

VERSION = {p: tomllib.loads((FOLDERS[p] / "pyproject.toml").read_text())["project"]["version"] for p in FOLDERS}


def test_tags_name_a_product_and_a_version():
    assert parse_tag("qguard-v1.0.0") == ("qguard", "1.0.0")
    assert parse_tag("refs/tags/qreadiness-v1.2.3") == ("qreadiness", "1.2.3")
    assert parse_tag("qipvpn-v2.2.0") == ("qipvpn", "2.2.0")
    assert parse_tag("refs/tags/qverify-v0.1.0") == ("qverify", "0.1.0")
    for bad in ("v1.0.0", "qguard-1.0.0", "storage-v1.0.0", "qguard-v1.0", "qguard-v1.0.0-rc1;rm", "tls-v1.3.0", "vpn-v1.3.0", "readiness-v1.4.0", "qvpn-v2.2.0"):
        with pytest.raises(ValueError):
            parse_tag(bad)


def test_the_tag_must_match_the_packaged_version_and_the_changelog():
    with pytest.raises(ValueError, match="pyproject"):
        check("qguard", "9.9.9", tags=["core-v1.0.0"])


@pytest.mark.parametrize("product", ["qguard", "qipvpn", "qreadiness", "qverify", "qcertificate"])
def test_a_product_needs_a_released_core_in_its_range(product):
    for tags in ([], ["core-v1.3.0", "core-v1.4.0", "core-v1.4.1"], ["core-v2.0.0", "core-v2.0.1"], ["core-v3.0.0"]):  # 2.1 brought firstrun
        with pytest.raises(ValueError, match="release core first"):
            check(product, VERSION[product], tags=tags)
    tags = ["core-v1.4.1", "core-v2.0.0", "core-v2.1.0", "core-v2.1.1", "core-v2.1.2", "core-v3.0.0"]
    assert check(product, VERSION[product], tags=tags) == "acxelin-core 2.1.2"
    floor = re.search(r"acxelin-core>=([\d.]+)", (FOLDERS[product] / "pyproject.toml").read_text())[1]
    assert check(product, VERSION[product], tags=[f"core-v{floor}"]) == f"acxelin-core {floor}"
    if floor != "2.1.0":  # QGuard 2.1.1 needs core 2.1.1: the core before it is refused
        with pytest.raises(ValueError, match="release core first"):
            check(product, VERSION[product], tags=["core-v2.1.0"])


def test_core_releases_need_no_core_tag():
    assert check("core", VERSION["core"], tags=[]) == f"acxelin-core {VERSION['core']}"


def test_a_dry_run_rehearses_a_product_before_core_is_released_and_publishes_nothing():
    assert "dry run" in check("qipvpn", VERSION["qipvpn"], tags=[], dry_run=True)
    with pytest.raises(ValueError, match="release core first"):
        check("qipvpn", VERSION["qipvpn"], tags=[])
    workflow = (Path(__file__).resolve().parents[2] / ".github/workflows/release-products.yml").read_text(encoding="utf-8")
    assert "workflow_dispatch" in workflow and "GITHUB_REF_NAME" not in workflow
    for step in ("name: GitHub release\n        if: env.DRY != 'true'", "name: Add it to the release\n        if: env.DRY != 'true'",
                 'if [ "$DRY" = true ]; then exit 0; fi\n          echo "${{ github.token }}" | docker login'):
        assert step in workflow, step


def test_every_workflow_s_run_blocks_stay_inside_their_block():
    """A line of a `run: |` script indented less than the script ends the block and makes GitHub refuse the whole workflow (a
    literal newline inside printf did this to release-products.yml, so no tag started a release). Each such line must be a key."""
    for f in (Path(__file__).resolve().parents[2] / ".github/workflows").glob("*.yml"):
        lines = f.read_text(encoding="utf-8").splitlines()
        for i, line in enumerate(lines):
            if not re.match(r"\s*(- )?run: [|>]-?\s*$", line):
                continue
            key = len(line) - len(line.lstrip(" -"))
            body = next((len(x) - len(x.lstrip()) for x in lines[i + 1:] if x.strip()), key + 1)
            for n, x in enumerate(lines[i + 1:], i + 2):
                if not x.strip() or len(x) - len(x.lstrip()) >= body:
                    continue
                assert re.match(r"\s*(- )?[\w-]+:", x) and len(x) - len(x.lstrip(" -")) <= key, f"{f.name}:{n} leaves its run block: {x!r}"
                break
