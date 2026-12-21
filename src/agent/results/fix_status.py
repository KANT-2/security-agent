from enum import StrEnum


class FixStatus(StrEnum):
    """Whether the distribution or ecosystem offers a fixed version (VUL-02).

    Findings from NVD (#108) have two of their own. UPSTREAM: NVD gives the first version fixed
    upstream, which the repository the package came from may not have yet. NO_RANGE: NVD gives
    no version range, so every version is taken as affected and there is no known fix.
    """

    AVAILABLE = "available"
    UBUNTU_PRO_ONLY = "ubuntu pro only"
    NONE = "none"
    UPSTREAM = "fixed upstream"
    NO_RANGE = "no version range"
