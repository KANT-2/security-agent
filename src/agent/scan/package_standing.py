from dataclasses import dataclass

from agent.results import Severity


@dataclass(frozen=True)
class PackageStanding:
    """One package with open vulnerabilities, over all the servers that have it (WEB-01).

    - `package`: its name, or "kernel" for the packages of a distribution's kernel.
    - `family`: the package manager of a language, such as PyPI, or "" for the packages of any
      distribution: its Redis and the Python library redis are fixed apart.
    - `severity`: the highest on any server, after what administrators lowered.
    - `exploited`: whether CISA's KEV list names one of them. False also when the vulnerability's
      record names no CVE or no list was downloaded: it is told only when it is known.
    - `running`: whether one of them is known to be in something that runs (#99).
    - `vulnerabilities`: the most it has on one server. Packages built from one source, such as
      a kernel's, share theirs: the one with the most counts.
    """

    package: str
    family: str
    malicious: bool
    severity: Severity | None
    fixable: bool
    exploited: bool
    running: bool
    vulnerabilities: int
    servers: int
