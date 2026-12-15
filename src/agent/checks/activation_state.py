from enum import StrEnum


class ActivationState(StrEnum):
    DRAFT = "draft"
    ALL_SERVERS = "all servers"
    SOME_SERVERS = "some servers"
    DISMISSED = "dismissed"
