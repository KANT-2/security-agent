from enum import StrEnum


class Triage(StrEnum):
    """The three answers of classification (#64). Only the code decides verdicts (AGT-03).

    The answer only decides whether a check is written. The findings of version matching stay in
    the report and the alerts whatever the answer is (AGT-05, AGT-04).
    """

    # Matching the installed version against the affected versions already decides it.
    MATCHING_IS_ENOUGH = "matching_is_enough"
    # Whether a server is affected depends on its configuration, so a check is written (#33).
    CHECK_NEEDED = "check_needed"
    # Neither version matching nor a check can tell more.
    NO_FURTHER_CHECK = "no_further_check"
