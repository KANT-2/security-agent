from datetime import UTC, datetime

import pytest

from agent.checks import Author, Check, CheckError, CheckExample, CheckLanguage
from agent.results import CheckResult, Status, UnknownError, UnknownReason
from agent.snapshots import Snapshot

CHECK = Check("passwords", "source", Author.MODEL)


class FlagLanguage(CheckLanguage):
    """Finds the snapshot vulnerable when its fact `flag` is true."""

    def validate(self, source, facts):
        pass

    def evaluate(self, check, snapshot):
        if "flag" not in snapshot.facts:
            raise UnknownError("flag", UnknownReason.NOT_COLLECTED)
        status = Status.VULNERABLE if snapshot.facts["flag"] else Status.OK
        return CheckResult(snapshot.server, check.name, status)


def example(expected, **facts):
    return CheckExample(expected, Snapshot("example", datetime.now(UTC), facts=facts))


def test_check_that_judges_both_examples_right_is_accepted():
    FlagLanguage().verify(
        CHECK, [example(Status.VULNERABLE, flag=True), example(Status.OK, flag=False)]
    )


def test_check_that_judges_an_example_wrong_is_refused():
    """AGT-04: the reason names the example."""
    with pytest.raises(CheckError, match="Example 2 should be ok, not vulnerable"):
        FlagLanguage().verify(
            CHECK, [example(Status.VULNERABLE, flag=True), example(Status.OK, flag=True)]
        )


def test_example_the_check_cannot_read_is_refused():
    with pytest.raises(CheckError, match="Example 1 could not be checked"):
        FlagLanguage().verify(CHECK, [example(Status.VULNERABLE), example(Status.OK, flag=False)])


@pytest.mark.parametrize("statuses", [[], [Status.VULNERABLE], [Status.OK, Status.OK]])
def test_vulnerable_and_safe_examples_are_both_needed(statuses):
    examples = [example(status, flag=status is Status.VULNERABLE) for status in statuses]
    with pytest.raises(CheckError, match="at least one vulnerable and one safe"):
        FlagLanguage().verify(CHECK, examples)
