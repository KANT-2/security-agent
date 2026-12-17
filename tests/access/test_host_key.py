import shutil
import subprocess

import pytest

from agent.access import HostKey
from agent.results import UnknownError, UnknownReason

# Windows answers a refused connection only after about two seconds of retries; Linux at once.
REFUSAL_SECONDS = 5.0

ED25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"


def test_host_key_is_read_without_logging_in(lab):
    """SRV-02: the administrator compares the fingerprint before anything is saved."""
    key = lab.run(lambda server: HostKey.fetch(server.address, server.port))
    assert key.public_key == lab.host_key.export_public_key("openssh").decode().strip()
    assert key.fingerprint == lab.host_key.get_fingerprint("sha256")
    assert key.algorithm == "ssh-ed25519"
    assert lab.attempts == [] and lab.commands == []


@pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="needs ssh-keygen to compare with")
def test_fingerprint_is_the_one_ssh_keygen_prints(tmp_path):
    path = tmp_path / "host.pub"
    path.write_text(ED25519 + "\n")
    printed = subprocess.run(
        ["ssh-keygen", "-lf", str(path)], capture_output=True, text=True, check=True
    ).stdout
    assert HostKey(ED25519).fingerprint == printed.split()[1]


def test_fingerprint_is_sha256_in_unpadded_base64():
    fingerprint = HostKey(ED25519).fingerprint
    assert fingerprint.startswith("SHA256:") and not fingerprint.endswith("=")
    assert len(fingerprint) == len("SHA256:") + 43


def test_unreachable_server_is_unknown(lab, monkeypatch):
    monkeypatch.setattr("agent.access.host_key.CONNECT_TIMEOUT_SECONDS", REFUSAL_SECONDS)

    async def body(server):
        with pytest.raises(UnknownError) as raised:
            await HostKey.fetch(server.address, 1)
        return raised.value.unknown

    unknown = lab.run(body)
    assert unknown.reason is UnknownReason.CONNECTION_FAILED
    assert unknown.detail == "the server refused the connection"
