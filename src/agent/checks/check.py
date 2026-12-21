from dataclasses import dataclass

from agent.checks.author import Author


@dataclass(frozen=True)
class Check:
    """One version of a check. `version` is 0 until CheckStore.save gives it a number.

    `advisories` are the ids of the vulnerabilities it is about, such as CVE-2024-6387. It then
    runs only on servers where matching finds one of them: a check sees settings and never
    versions, so without them it would call a patched server vulnerable. One without any is
    about a setting alone and runs wherever it is active (CHK-03, 2026-12-21). The check language
    does not know them.
    """

    name: str
    source: str
    author: Author
    version: int = 0
    advisories: tuple[str, ...] = ()
