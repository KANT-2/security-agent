from enum import StrEnum


class Status(StrEnum):
    VULNERABLE = "vulnerable"
    OK = "ok"
    UNKNOWN = "unknown"
