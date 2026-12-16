from agent.web.check_summary import CheckSummary
from agent.web.example_summary import ExampleSummary


class CheckDetail(CheckSummary):
    """What the administrator sees before activating a version (SRV-04)."""

    source: str
    previous_source: str | None
    examples: list[ExampleSummary]
