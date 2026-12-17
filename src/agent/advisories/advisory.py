from dataclasses import dataclass

from agent.advisories.affected_range import AffectedRange


@dataclass(frozen=True, slots=True)
class Advisory:
    """One OSV record for one package. `malicious` marks MAL- records (VUL-05).

    `ecosystem` is the OSV ecosystem as the record names it, such as Ubuntu:Pro:22.04:LTS.
    `versions` lists affected versions only for packages whose ranges cannot be compared, as those
    of git commits. `aliases` holds the record's aliases and the upstream ids it covers, such as
    CVE ids.
    """

    id: str
    ecosystem: str
    package: str
    ranges: tuple[AffectedRange, ...] = ()
    versions: tuple[str, ...] = ()
    aliases: tuple[str, ...] = ()
    summary: str = ""
    malicious: bool = False
    withdrawn: bool = False
