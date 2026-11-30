# Acxelin QVerify

QVerify helps security and infrastructure teams verify that their TLS endpoints and credentials meet their post-quantum migration policy.

```text
python -m pip install ./core "./products/verify[mcp]"
acxelin-qverify --config verify.toml endpoint public --policy observe --json
acxelin-qverify --config verify.toml console
acxelin-qverify --config verify.toml mcp
```

It runs independently of the other Acxelin products. Verify mode uses ordinary TLS 1.3 handshakes and local certificate validation.
Challenge reviews recorded decisions from operator-controlled conformance fixtures.
See the [manual](docs/manual.md) for the inventory format, policy choices, and verdicts.

Run `sh install.sh` on Linux or macOS, or run `install.ps1` in PowerShell on Windows. These installers can use
the wheels in a release folder without internet access. Run `acxelin-qverify doctor` to check OpenSSL.
