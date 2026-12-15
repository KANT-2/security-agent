import pytest

from agent.checks import CheckError, CheckExample
from agent.packages import Package
from agent.probes import FactSpec, FactType
from agent.results import Status

CATALOG = {
    spec.name: spec
    for spec in (
        FactSpec("sshd.password_authentication", "file", "/etc/ssh/sshd_config", FactType.BOOLEAN),
        FactSpec("sshd.ciphers", "file", "/etc/ssh/sshd_config", FactType.TEXT, many=True),
        FactSpec("sshd.port", "file", "/etc/ssh/sshd_config", FactType.NUMBER),
    )
}


def test_example_becomes_a_snapshot_of_no_real_server():
    data = {
        "facts": {"sshd.password_authentication": True, "sshd.ciphers": ["aes128-ctr"]},
        "packages": [{"ecosystem": "Debian:12", "name": "openssh", "version": "1:9.2p1-2"}],
    }
    example = CheckExample.from_model(Status.VULNERABLE, data, CATALOG)
    assert example.expected is Status.VULNERABLE
    assert example.snapshot.server == "example"
    assert example.snapshot.facts == {
        "sshd.password_authentication": True,
        "sshd.ciphers": ("aes128-ctr",),
    }
    assert example.snapshot.inventory.packages == (Package("Debian:12", "openssh", "1:9.2p1-2"),)


@pytest.mark.parametrize(
    "data",
    [
        "facts",
        {"facts": {}, "server": "web1.internal"},
        {"packages": {"name": "openssh"}},
        {"packages": [{"name": "openssh", "version": "1"}]},
        {"packages": [{"ecosystem": "Debian:12", "name": "openssh", "version": 1}]},
    ],
)
def test_example_of_another_shape_is_refused(data):
    with pytest.raises(CheckError):
        CheckExample.from_model(Status.OK, data, CATALOG)


@pytest.mark.parametrize(
    ("facts", "message"),
    [
        ({"sshd.banner": "x"}, "'sshd.banner' is not in the catalog"),
        ({"sshd.port": "22"}, "'sshd.port' must be a number value"),
        ({"sshd.ciphers": "aes128-ctr"}, "'sshd.ciphers' must be a list of text values"),
        ({"sshd.password_authentication": {"nested": True}}, "must be a boolean value"),
    ],
)
def test_example_facts_must_match_the_catalog(facts, message):
    """AGT-04: a check cannot pass with values real snapshots never hold."""
    with pytest.raises(CheckError, match=message):
        CheckExample.from_model(Status.OK, {"facts": facts}, CATALOG)
