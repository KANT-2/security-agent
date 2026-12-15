from enum import StrEnum


class FactType(StrEnum):
    """The shape of a fact's value (CHK-06). TEXT is allowed only with a stated reason."""

    BOOLEAN = "boolean"
    NUMBER = "number"
    VERSION = "version"
    CHOICE = "choice"
    TEXT = "text"
