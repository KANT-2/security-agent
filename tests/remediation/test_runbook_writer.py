"""Runbooks: what an administrator runs to fix a vulnerability, made by code (#61)."""

import pytest

from agent.remediation import (
    ChangeKind,
    Impact,
    Restart,
    RunbookWriter,
    ServerImpact,
    ServiceState,
    Simulation,
    SimulationOutcome,
    UpgradeAnalyzer,
    UpgradeTester,
)
from agent.remediation.runbook_writer import (
    NO_FIX,
    PACKAGE_PLACEHOLDER,
    PRO_ONLY,
    UNSAFE,
    VERSION_PLACEHOLDER,
)
from agent.results import FixStatus

REMOVES = Simulation(
    SimulationOutcome.PASSED, ("libssl3",), ("openssl",), ("libssl1.1",), "", "debian:12"
)


class FixedTester(UpgradeTester):
    def __init__(self, simulation=None):
        self.simulation = simulation or Simulation.unknown("no test environment")

    def simulate(self, target):
        return self.simulation


def _found(
    ecosystem="Debian:12",
    package="openssl",
    version="3.0.11-1~deb12u2",
    fixed="3.0.13-1~deb12u1",
    server="web1",
    **changes,
):
    fields = {
        "server": server,
        "ecosystem": ecosystem,
        "package": package,
        "version": version,
        "fix": FixStatus.AVAILABLE,
        "fixed_version": fixed,
        "location": None,
        "restart": Restart.LIBRARY_USERS,
    }
    return ServerImpact(**(fields | changes))


def _runbook(*found, advisory="CVE-2024-0001", simulation=None):
    writer = RunbookWriter(UpgradeAnalyzer(FixedTester(simulation)))
    return writer.write_for(Impact(advisory, found), found[0].server)


@pytest.mark.parametrize(
    ("found", "upgrade", "verify", "rollback"),
    [
        (
            _found(),
            (
                "sudo apt-get install --only-upgrade $(dpkg-query -W"
                " -f='${binary:Package} ${source:Package}\\n' | awk '$2 == \"openssl\" {print $1}')"
            ),
            "awk '$3 == \"openssl\"'",
            "sudo apt-get install --allow-downgrades <binary package>=3.0.11-1~deb12u2",
        ),
        (
            _found("Red Hat:enterprise_linux:9", "openssl", "1:3.0.7-25.el9", "1:3.0.7-27.el9"),
            "sudo dnf upgrade -y 'openssl-1:3.0.7-27.el9'",
            "rpm -q openssl",
            "sudo dnf downgrade 'openssl-1:3.0.7-25.el9'",
        ),
        (
            _found("Alpine:v3.19", "openssl", "3.1.4-r5", "3.1.4-r6"),
            (
                "sudo apk upgrade $(apk list --installed 2>/dev/null"
                " | awk '/\\{openssl\\}/ {sub(/-[0-9].*/, \"\", $1); print $1}')"
            ),
            "grep -F '{openssl}'",
            "sudo apk add '<binary package>=3.1.4-r5'",
        ),
        (
            _found("PyPI", "django", "4.2.1", "4.2.2", location="/srv/app"),
            "python3 -m pip install 'django==4.2.2'",
            "python3 -m pip show django",
            "python3 -m pip install 'django==4.2.1'",
        ),
        (
            _found("npm", "lodash", "4.17.20", "4.17.21", location="/srv/web"),
            "npm install 'lodash@4.17.21'",
            "npm ls lodash",
            "npm install 'lodash@4.17.20'",
        ),
    ],
)
def test_each_ecosystem_gets_its_own_commands(found, upgrade, verify, rollback):
    [step] = _runbook(found).steps
    assert upgrade in step.upgrade
    assert any(verify in command for command in step.verify)
    assert step.rollback == (rollback,)


def test_finding_without_a_fixed_version_has_no_upgrade_command():
    [step] = _runbook(_found(fix=FixStatus.NONE, fixed=None)).steps
    assert (step.upgrade, step.verify, step.rollback) == ((), (), ())
    assert step.notes == (NO_FIX,)
    assert step.test.change is ChangeKind.UNKNOWN


def test_fix_only_in_ubuntu_pro_says_so_without_commands():
    found = _found("Ubuntu:22.04:LTS", fix=FixStatus.UBUNTU_PRO_ONLY)
    [step] = _runbook(found).steps
    assert step.upgrade == ()
    assert step.notes == (PRO_ONLY,)


@pytest.mark.parametrize(
    ("package", "fixed"),
    [("openssl;reboot", "3.0.13-1~deb12u1"), ("openssl", "3.0.13$(id)"), ("openssl", "--yes")],
)
def test_value_that_may_not_go_into_a_command_is_a_placeholder(package, fixed):
    [step] = _runbook(_found(package=package, fixed=fixed)).steps
    commands = "\n".join((*step.upgrade, *step.verify, *step.rollback))
    assert PACKAGE_PLACEHOLDER in commands
    assert VERSION_PLACEHOLDER in step.upgrade[1] or PACKAGE_PLACEHOLDER in step.upgrade[1]
    assert package not in commands or package == "openssl"
    assert fixed not in commands
    assert step.notes[0] == UNSAFE


def test_installed_version_that_may_not_go_into_a_command_is_a_placeholder():
    [step] = _runbook(_found(version="1.0;id")).steps
    assert step.rollback == (
        f"sudo apt-get install --allow-downgrades <binary package>={VERSION_PLACEHOLDER}",
    )
    assert "1.0;id" not in "\n".join(step.rollback)


def test_restart_follows_what_the_package_needs():
    kernel = _found(package="linux", restart=Restart.REBOOT)
    ssh = _found(
        package="openssh",
        restart=Restart.SERVICES,
        services=(ServiceState("ssh", True), ServiceState("bad;name", True)),
    )
    library = _found(restart=Restart.LIBRARY_USERS)
    runbook = _runbook(kernel, ssh, library)
    assert runbook.restart == (
        "sudo reboot",
        "uname -r",
        "sudo systemctl restart ssh",
        "systemctl is-active ssh",
    )
    assert "Restart every service that loaded the old openssl." in runbook.restart_notes
    assert "`sudo needrestart -r l` lists them." in runbook.restart_notes


def test_runbook_tells_what_the_upgrade_would_change():
    markdown = _runbook(_found(), simulation=REMOVES).markdown()
    assert "- Change: the upstream version changes within its major version" in markdown
    assert "- Upgrade test: passed in debian:12" in markdown
    assert "- Would also remove: libssl1.1" in markdown


def test_runbook_ends_with_the_next_scan():
    runbook = _runbook(_found())
    assert runbook.check == (
        "After the upgrade and restart, run `vuln-agent scan web1` and check that"
        " CVE-2024-0001 is no longer listed for web1."
    )
    assert "## Check" in runbook.markdown()


def test_markdown_without_a_model_says_why_there_is_no_explanation():
    runbook = _runbook(_found()).explained(note="no model is set")
    markdown = runbook.markdown()
    assert "## Explanation written by a model\n\nNone: no model is set.\n" in markdown
    assert "The agent runs none of this." in markdown


def test_model_explanation_is_quoted_apart_from_the_commands():
    runbook = _runbook(_found())
    explained = runbook.explained("It lets an attacker read memory.\n\nRestart nginx after it.")
    assert explained.steps == runbook.steps
    assert explained.restart == runbook.restart
    assert explained.markdown().endswith(
        "## Explanation written by a model\n\n"
        "> It lets an attacker read memory.\n>\n> Restart nginx after it.\n"
    )


def test_a_runbook_for_each_affected_server():
    impact = Impact("CVE-2024-0001", (_found(server="web1"), _found(server="db1")))
    writer = RunbookWriter(UpgradeAnalyzer(FixedTester()))
    assert [r.server for r in writer.write(impact)] == ["db1", "web1"]
    with pytest.raises(LookupError):
        writer.write_for(impact, "mail1")


def test_unsafe_location_is_not_shown():
    [step] = _runbook(_found("PyPI", "django", "4.2.1", "4.2.2", location="/srv/`id`")).steps
    assert not any("/srv" in note for note in step.notes)
    [step] = _runbook(_found("PyPI", "django", "4.2.1", "4.2.2", location="/srv/app")).steps
    assert "Installed at /srv/app." in step.notes
