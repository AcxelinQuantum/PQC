"""What Acxelin QCertificate's commands share: the CA passphrase and how to schedule a job."""
import os
from pathlib import Path

from acxelin_core.cli import ask
from acxelin_core.pki import CAError, encrypted

CA_PASS_ENV = "ACXELIN_TLS_CA_PASSPHRASE"  # the name QGuard 2.x used, kept so existing scripts and services keep working


def ca_passphrase(root, new=False):
    """From ACXELIN_TLS_CA_PASSPHRASE or a prompt, and only when the CA key is (or will be) encrypted."""
    if not new and not encrypted(Path(root) / "ca.key"):
        return None
    given = os.environ.get(CA_PASS_ENV)
    if given:
        return given.encode()
    if not new:
        return ask("CA passphrase: ", f"set {CA_PASS_ENV}")
    instead = f"set {CA_PASS_ENV}, or pass --no-encrypt to leave the CA key unencrypted"
    p1, p2 = ask("New CA passphrase: ", instead), ask("Repeat: ", instead)
    if p1 != p2:
        raise CAError("the passphrases do not match")
    return p1


def schedule_hint():
    """How this platform runs a command on a schedule, for advice such as "renew it daily"."""
    return "a scheduled task (Task Scheduler)" if os.name == "nt" else "cron or a systemd timer"
