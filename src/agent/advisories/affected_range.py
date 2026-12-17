from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class AffectedRange:
    """Affected from `introduced` up to, but not including, `fixed`.

    `last_affected` is used instead when no fixed version is known. An `introduced` of "0" means
    every earlier version.
    """

    introduced: str
    fixed: str | None = None
    last_affected: str | None = None
