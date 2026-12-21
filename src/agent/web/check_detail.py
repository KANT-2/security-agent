from agent.checks import UnusualCharacter
from agent.web.check_summary import CheckSummary
from agent.web.example_summary import ExampleSummary
from agent.web.replaced_version import ReplacedVersion


class CheckDetail(CheckSummary):
    """What the administrator sees before activating a version (SRV-04)."""

    source: str
    # None if no older version is in use: the whole source is then new.
    replaces: ReplacedVersion | None
    unusual_characters: list[UnusualCharacter]
    examples: list[ExampleSummary]
