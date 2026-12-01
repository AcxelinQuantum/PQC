"""The release signature the workflow makes is the one `update` checks, and it covers the archive's name and every byte."""
import sys
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import sign_release  # noqa: E402


def test_a_signed_archive_verifies_and_a_changed_or_renamed_one_does_not(tmp_path):
    private, public = tmp_path / "release.pem", tmp_path / "release-key.pem"
    sign_release.keygen(private, public)
    archive = tmp_path / "acxelin-qguard-2.1.0-wheelhouse.tar.gz"
    archive.write_bytes(b"the release")
    sign_release.sign(archive, private.read_bytes())
    assert sign_release.verify(archive, public)
    archive.write_bytes(b"the release, changed")
    with pytest.raises(InvalidSignature):
        sign_release.verify(archive, public)
    archive.write_bytes(b"the release")
    renamed = tmp_path / "acxelin-qguard-2.2.0-wheelhouse.tar.gz"
    renamed.write_bytes(archive.read_bytes())
    (tmp_path / (renamed.name + ".sig")).write_bytes((tmp_path / (archive.name + ".sig")).read_bytes())
    with pytest.raises(InvalidSignature):
        sign_release.verify(renamed, public)


def test_the_release_workflow_signs_the_archive_and_publishes_the_signature():
    text = (ROOT / ".github/workflows/release-products.yml").read_text(encoding="utf-8")
    assert "tools/sign_release.py sign" in text and "RELEASE_SIGNING_KEY" in text
    assert text.count("$sig SHA256SUMS") >= 2, "both the create and the rebuild-in-place paths upload the signature"
    assert "sha256sum \"$name.tar.gz\" $sig " in text, "SHA256SUMS lists the signature too"
