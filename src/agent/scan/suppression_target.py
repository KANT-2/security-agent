from enum import StrEnum


class SuppressionTarget(StrEnum):
    """What a suppression hides (AGT-04)."""

    # Findings of one advisory, by its id.
    ADVISORY = "advisory"
    # Vulnerable verdicts of one check, by its name, whatever its version.
    CHECK = "check"
