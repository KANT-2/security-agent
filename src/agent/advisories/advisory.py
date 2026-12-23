from dataclasses import dataclass
from datetime import datetime

from agent.advisories.affected_range import AffectedRange
from agent.results import Severity


@dataclass(frozen=True, slots=True)
class Advisory:
    """One OSV record for one package. `malicious` marks MAL- records (VUL-05).

    `ecosystem` is the OSV ecosystem as the record names it, such as Ubuntu:Pro:22.04:LTS.
    `versions` lists affected versions only for packages whose ranges cannot be compared, as those
    of git commits. `releases` lists the affected versions Maven's records name beside their ranges:
    each was really released, which tells a library from a jar that only shares its name (VUL-04).
    `aliases` holds the record's aliases and the upstream ids it covers, such as
    CVE ids. `published` is when OSV says the record was published, in UTC, or None if it does
    not say: a vulnerability is new if it was published after the date the administrator set
    (AGT-05, 2026-12-20). `severity` is how the record rates it for this package, or None (#39).
    `details` say why it is vulnerable. Debian, Ubuntu and Alpine write only them, and no summary. The
    store keeps them apart, once a record: `find` leaves them out, and `text` reads them.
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
    published: datetime | None = None
    releases: tuple[str, ...] = ()
    severity: Severity | None = None
    details: str = ""
