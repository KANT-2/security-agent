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
    # The check itself said `unknown`: it read its facts and leaves the verdict open (CHK-03).
    UNDECIDED = "undecided"
    # Software that was found but that nothing here can check, such as packages of another
    # repository than the distribution's or containers (CHK-07). It is listed apart and does not
    # make a server UNKNOWN.
    NOT_COVERED = "not covered"
