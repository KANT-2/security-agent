"""One vulnerability in one place is one thing to fix, however many records name it (REM-01)."""

from dataclasses import replace

import pytest

from agent.remediation import (
    Impact,
    Restart,
    RunbookWriter,
    ServerImpact,
    UpgradeAnalyzer,
    each_place,
    format_impact,
)
from agent.remediation.no_upgrade_tester import NoUpgradeTester
from agent.results import FixStatus, Severity

GHSA = ServerImpact(
    "web1",
    "PyPI",
    "jinja2",
    "2.10",
    FixStatus.AVAILABLE,
    "2.10.1",
    "/srv/shop",
    Restart.APPLICATION,
    advisory_id="GHSA-1",
    severity=Severity.HIGH,
)
PYSEC = replace(GHSA, advisory_id="PYSEC-1", severity=None)


def test_the_newest_fix_is_kept_with_the_highest_severity():
    newer = replace(PYSEC, fixed_version="2.11.3")
    unfixed = replace(PYSEC, advisory_id="PYSEC-2", fix=FixStatus.NONE, fixed_version=None)
    for records in ((GHSA, newer, unfixed), (unfixed, newer, GHSA)):
        [kept] = each_place(records)
        assert (kept.fixed_version, kept.severity) == ("2.11.3", Severity.HIGH)


def test_other_places_servers_and_versions_stay_apart():
    others = [
        replace(GHSA, location="/srv/other"),
        replace(GHSA, version="2.9"),
        replace(GHSA, server="web2"),
        replace(GHSA, package="markupsafe"),
    ]
    assert each_place([GHSA, *others, PYSEC]) == [GHSA, *others]


def test_it_is_suppressed_only_when_every_record_is():
    """AGT-04: what is still told of must not look suppressed."""
    hidden = replace(GHSA, suppressed=True)
    assert [each.suppressed for each in each_place([hidden, PYSEC])] == [False]
    assert [each.suppressed for each in each_place([hidden, replace(PYSEC, suppressed=True)])] == [
        True
    ]


@pytest.mark.parametrize(
    "ecosystem",
    [
        "PyPI",
        "npm",
        "Go",
        "Maven",
        "crates.io",
        "NuGet",
        "Packagist",
        "RubyGems",
        "Debian:12",
        "Ubuntu:24.04:LTS",
        "Alpine:v3.19",
        "Red Hat:enterprise_linux:9",
        "NVD",
    ],
)
def test_records_without_a_fix_are_put_together_in_every_ecosystem(ecosystem):
    none = replace(GHSA, ecosystem=ecosystem, fix=FixStatus.NONE, fixed_version=None)
    fixed = replace(none, fix=FixStatus.AVAILABLE, fixed_version="2.10.1")
    assert each_place([none, replace(none, advisory_id="other")]) == [none]
    assert each_place([none, fixed]) == each_place([fixed, none]) == [fixed]


def test_a_runbook_has_one_step_for_the_package_and_the_impact_one_line():
    impact = Impact("CVE-2019-10906", (GHSA, PYSEC), records=("GHSA-1", "PYSEC-1"))
    runbook = RunbookWriter(UpgradeAnalyzer(NoUpgradeTester())).write_for(impact, "web1")
    assert [step.upgrade for step in runbook.steps] == [
        ("python3 -m pip install 'jinja2==2.10.1'",)
    ]
    text = format_impact(impact)
    assert text.count("- web1:") == 1
    assert "Found by: GHSA-1, PYSEC-1" in text
