from enum import StrEnum


class SimulationOutcome(StrEnum):
    """How a simulated upgrade in a test environment ended (#60).

    PASSED says only that the package manager would install the fixed version: the server's own
    settings and data are not in the test environment. UNKNOWN is never read as PASSED (CHK-04).
    """

    PASSED = "passed"
    FAILED = "failed"
    UNKNOWN = "unknown"
