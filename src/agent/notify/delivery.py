from dataclasses import dataclass


@dataclass(frozen=True)
class Delivery:
    """Whether a notification went out on one channel.

    `error_kind` is the type name of the error when it failed, never its message, which may hold
    a webhook address or a password (OPS-02).
    """

    channel: str
    error_kind: str = ""

    @property
    def sent(self) -> bool:
        return not self.error_kind
