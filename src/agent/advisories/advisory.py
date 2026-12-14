from dataclasses import dataclass

from agent.advisories.affected_range import AffectedRange


@dataclass(frozen=True)
class Advisory:
    """One OSV record for one package. `malicious` marks MAL- records (VUL-05)."""

    id: str
    ecosystem: str
    package: str
    ranges: tuple[AffectedRange, ...] = ()
    versions: tuple[str, ...] = ()
    aliases: tuple[str, ...] = ()
    summary: str = ""
    malicious: bool = False
    withdrawn: bool = False
