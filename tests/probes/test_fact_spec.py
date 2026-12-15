import pytest

from agent.probes import FactSpec, FactType


@pytest.mark.parametrize(
    ("probe", "subject", "secret"),
    [
        ("file", "/etc/shadow", True),
        ("file", "/etc/ssh/../shadow", True),
        ("file", "/etc/ssh/ssh_host_ed25519_key", True),
        ("file", "/home/deploy/.ssh/id_ed25519", True),
        ("file", "/srv/app/.env", True),
        ("file", "/srv/app/.env.production", True),
        ("file", "/etc/nginx/tls/site.key", True),
        ("file", "/etc/ssh/sshd_config", False),
        ("file", "/etc/ssh/ssh_host_ed25519_key.pub", False),
        ("service", "/srv/app/.env", False),
    ],
)
def test_secret_files_are_known_by_their_path(probe, subject, secret):
    """CHK-06: whoever writes the entry cannot make a secret file readable."""
    assert FactSpec("f", probe, subject, FactType.TEXT).secret is secret


@pytest.mark.parametrize(
    ("spec", "value", "accepted"),
    [
        (FactSpec("f", "file", "/x", FactType.BOOLEAN), True, True),
        (FactSpec("f", "file", "/x", FactType.BOOLEAN), "yes", False),
        (FactSpec("f", "file", "/x", FactType.NUMBER), 22, True),
        (FactSpec("f", "file", "/x", FactType.NUMBER), "22", False),
        (FactSpec("f", "file", "/x", FactType.NUMBER), True, False),
        (FactSpec("f", "file", "/x", FactType.CHOICE, choices=("no", "yes")), "no", True),
        (FactSpec("f", "file", "/x", FactType.CHOICE, choices=("no", "yes")), "maybe", False),
        (FactSpec("f", "file", "/x", FactType.VERSION, many=True), ("1.2", "1.3"), True),
        (FactSpec("f", "file", "/x", FactType.VERSION, many=True), "1.2", False),
        (FactSpec("f", "file", "/x", FactType.VERSION), ("1.2",), False),
    ],
)
def test_values_must_have_the_promised_shape(spec, value, accepted):
    assert spec.accepts(value) is accepted
