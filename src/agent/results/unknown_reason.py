from enum import StrEnum


class UnknownReason(StrEnum):
    PERMISSION_DENIED = "permission denied"
    ROOT_REQUIRED = "root required"
    CONNECTION_FAILED = "connection failed"
    TIMED_OUT = "timed out"
    HOST_KEY_MISMATCH = "host key mismatch"
    NO_ADVISORY_DATA = "no advisory data"
    ADVISORIES_OUTDATED = "advisories outdated"
    INCOMPLETE = "incomplete"
    NOT_COLLECTED = "not collected"
    COLLECTION_FAILED = "collection failed"
    CHECK_FAILED = "check failed"
