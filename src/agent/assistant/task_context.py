from dataclasses import dataclass, field

from agent.results import ServerReport


@dataclass
class TaskContext:
    """Per-run data that is not kept in the conversation state.

    `reports` collects the verdicts of the tools as objects. The model sees only their text.
    """

    reports: list[ServerReport] = field(default_factory=list)
