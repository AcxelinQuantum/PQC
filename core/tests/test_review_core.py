"""Tests for Windows PATH permission handling in OpenSSL library discovery."""
import os
import platform

from acxelin_core import openssl


def test_windows_openssl_discovery_skips_unreadable_path_folders(monkeypatch, tmp_path):
    blocked = tmp_path / "restricted"
    blocked.mkdir()
    good = tmp_path / "good"
    good.mkdir()
    dll = good / "libcrypto-3-x64.dll"
    dll.write_bytes(b"")

    real_listdir = os.listdir

    def fake_listdir(path):
        if os.path.normcase(str(path)) == os.path.normcase(str(blocked)):
            raise PermissionError(13, "Access is denied", str(path))
        return real_listdir(path)

    monkeypatch.setattr(platform, "system", lambda: "Windows")
    monkeypatch.setattr(openssl, "windows_folders", lambda: [str(blocked), str(good)])
    monkeypatch.setattr(os, "listdir", fake_listdir)
    monkeypatch.setattr(openssl, "_dll_version", lambda _: (3, 5))

    assert openssl._names("crypto") == [str(dll)]
