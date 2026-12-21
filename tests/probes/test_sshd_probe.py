"""CHK-01: sshd's settings, as sshd -T prints them. Real output comes from the OpenSSH test server."""

import asyncio
from unittest.mock import create_autospec

import pytest

from agent.access import CommandResult, RootReader, SshSession, Target
from agent.access.commands import sshd_settings
from agent.probes import FactSpec, FactType
from agent.probes.sshd_probe import SshdProbe
from agent.results import UnknownError, UnknownReason
from agent.servers import Server

SERVER = Server("web1", "10.0.0.7", "scan", "/keys/scan", "ssh-ed25519 AAAA")
PERMIT = ("yes", "prohibit-password", "without-password", "forced-commands-only", "no")
FACTS = {
    "sshd.permit_root_login": FactSpec(
        "sshd.permit_root_login",
        "sshd",
        "",
        FactType.CHOICE,
        "permitrootlogin",
        choices=PERMIT,
        root=True,
    ),
    "sshd.password_authentication": FactSpec(
        "sshd.password_authentication",
        "sshd",
        "",
        FactType.BOOLEAN,
        "passwordauthentication",
        root=True,
    ),
    "sshd.permit_empty_passwords": FactSpec(
        "sshd.permit_empty_passwords",
        "sshd",
        "",
        FactType.BOOLEAN,
        "permitemptypasswords",
        root=True,
    ),
    "sshd.max_auth_tries": FactSpec(
        "sshd.max_auth_tries", "sshd", "", FactType.NUMBER, "maxauthtries", root=True
    ),
    "sshd.x11_forwarding": FactSpec(
        "sshd.x11_forwarding", "sshd", "", FactType.BOOLEAN, "x11forwarding", root=True
    ),
}


def target(answer):
    """A target whose sshd -T, run as root, answers with `answer`: (exit code, output, errors)."""
    root = create_autospec(RootReader, instance=True)
    root.run.return_value = CommandResult(*answer)
    return Target(SERVER, create_autospec(SshSession, instance=True), root)


def read(answer, spec):
    try:
        return asyncio.run(SshdProbe().read(target(answer), spec))
    except UnknownError as error:
        return error.unknown


def test_settings_are_what_sshd_uses(openssh, tmp_path):
    """Includes are read, defaults filled in, and Match blocks left out: as sshd -T does."""
    (openssh.folder / "conf.d").mkdir()
    (openssh.folder / "conf.d/10-x11.conf").write_text("X11Forwarding yes\n")
    output = openssh.settings(
        f"Include {openssh.folder}/conf.d/*.conf\n"
        "PermitRootLogin no\n"
        "MaxAuthTries 3\n"
        "Match User bob\n"
        "    PermitRootLogin yes\n"
    )
    found = {name: read((0, output, ""), spec) for name, spec in FACTS.items()}
    assert found == {
        "sshd.permit_root_login": "no",
        "sshd.password_authentication": False,
        "sshd.permit_empty_passwords": False,
        "sshd.max_auth_tries": 3,
        "sshd.x11_forwarding": True,
    }


def test_only_the_settings_of_the_catalog_leave_the_probe(openssh):
    """CHK-06: other settings, such as a command with a password, are dropped with the output."""
    output = openssh.settings(
        "AuthorizedKeysCommand /usr/local/bin/keys --token hunter2\n"
        "AuthorizedKeysCommandUser nobody\n"
    )
    assert "hunter2" in output
    for spec in FACTS.values():
        value = read((0, output, ""), spec)
        assert "hunter2" not in repr(value)
    wrong = FactSpec(
        "sshd.command", "sshd", "", FactType.NUMBER, "authorizedkeyscommand", root=True
    )
    unknown = read((0, output, ""), wrong)
    assert (unknown.reason, unknown.detail) == (
        UnknownReason.COLLECTION_FAILED,
        "not a number value",
    )


def test_settings_are_read_only_as_an_administrator_allowed():
    """SRV-05: an entry not marked root by an administrator never runs anything as root."""
    spec = FactSpec("sshd.max_auth_tries", "sshd", "", FactType.NUMBER, "maxauthtries")
    probe_target = target((0, "maxauthtries 6\n", ""))
    with pytest.raises(UnknownError) as raised:
        asyncio.run(SshdProbe().read(probe_target, spec))
    assert raised.value.unknown.reason is UnknownReason.ROOT_REQUIRED
    probe_target.root.run.assert_not_called()


def test_sshd_t_runs_as_root_for_the_users_decision():
    probe_target = target((0, "maxauthtries 6\n", ""))
    assert asyncio.run(SshdProbe().read(probe_target, FACTS["sshd.max_auth_tries"])) == 6
    [(request, command)] = [call.args for call in probe_target.root.run.call_args_list]
    assert (request.server, request.fact, request.path) == ("web1", "sshd settings", "sshd -T")
    assert command == sshd_settings()


@pytest.mark.parametrize(
    ("answer", "reason", "detail"),
    [
        (
            (255, "", "/etc/ssh/sshd_config line 3: Bad option: Secret hunter2"),
            UnknownReason.COLLECTION_FAILED,
            "sshd gave no settings",
        ),
        ((0, "", ""), UnknownReason.COLLECTION_FAILED, "sshd gave no settings"),
        ((0, "Bad Line hunter2\n", ""), UnknownReason.COLLECTION_FAILED, "not what sshd -T prints"),
        ((0, "port 22\n", ""), UnknownReason.NOT_COLLECTED, "sshd has no such setting"),
    ],
)
def test_what_cannot_be_read_is_unknown(answer, reason, detail):
    """CHK-04, with the fact's name and none of sshd's words."""
    unknown = read(answer, FACTS["sshd.max_auth_tries"])
    assert (unknown.subject, unknown.reason, unknown.detail) == (
        "sshd.max_auth_tries",
        reason,
        detail,
    )


def test_several_values_are_read_only_as_many():
    output = "listenaddress 0.0.0.0:22\nlistenaddress [::]:22\n"
    one = FactSpec("sshd.listen", "sshd", "", FactType.TEXT, "listenaddress", reason="r", root=True)
    assert read((0, output, ""), one).detail == "sshd gives it several values"
    many = FactSpec(
        "sshd.listen", "sshd", "", FactType.TEXT, "listenaddress", many=True, reason="r", root=True
    )
    assert read((0, output, ""), many) == ("0.0.0.0:22", "[::]:22")


def test_the_names_of_a_list_are_read_apart():
    """sshd -T prints ciphers and MACs on one line, with commas."""
    output = "ciphers chacha20-poly1305@openssh.com,aes256-ctr\nbanner a,b\nmacs \n"
    ciphers, macs, banner = (
        FactSpec("x", "sshd", "", FactType.TEXT, key, many=True, reason="r", root=True)
        for key in ("ciphers", "macs", "banner")
    )
    assert read((0, output, ""), ciphers) == ("chacha20-poly1305@openssh.com", "aes256-ctr")
    # A comma in another setting is part of its value.
    assert read((0, output, ""), banner) == ("a,b",)
    # sshd always has some MACs, so none is not an answer (CHK-04).
    assert read((0, output, ""), macs).detail == "sshd gives an empty list"


@pytest.mark.parametrize("printed", ["prohibit-password", "without-password"])
def test_two_names_of_one_setting_are_one_value(printed):
    """CHK-06: OpenSSH up to 10.0 prints the old name, whichever one the settings have."""
    spec = FACTS["sshd.permit_root_login"]
    assert read((0, f"permitrootlogin {printed}\n", ""), spec) == "prohibit-password"
    # An entry that knows the old name alone keeps it.
    old = FactSpec("x", "sshd", "", FactType.CHOICE, spec.key, choices=(printed, "no"), root=True)
    assert read((0, f"permitrootlogin {printed}\n", ""), old) == printed
