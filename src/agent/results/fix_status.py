from enum import StrEnum


class FixStatus(StrEnum):
    """Whether the distribution or ecosystem offers a fixed version (VUL-02)."""

    AVAILABLE = "available"
    UBUNTU_PRO_ONLY = "ubuntu pro only"
    NONE = "none"
