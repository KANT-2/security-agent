from enum import StrEnum


class RootDecision(StrEnum):
    ONCE = "once"
    ALWAYS = "always"
    DENY = "deny"
