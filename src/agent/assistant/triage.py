from enum import StrEnum


class Triage(StrEnum):
    """What a vulnerability needs besides matching package versions. Never a verdict (AGT-03)."""

    MATCHING_IS_ENOUGH = "matching_is_enough"
    CHECK_NEEDED = "check_needed"
    NO_FURTHER_CHECK = "no_further_check"
