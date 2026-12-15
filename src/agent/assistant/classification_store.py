from pathlib import Path

from agent.assistant.classification import Classification


class ClassificationStore:
    """How vulnerabilities were sorted, so that none is sent to the model twice.

    Where they are kept, and whether earlier ones are kept too, is undecided.
    """

    def __init__(self, path: Path) -> None:
        self.path = path

    def get(self, advisory_id: str) -> Classification | None:
        """Return the latest classification of a vulnerability, or None if it was never sorted."""
        raise NotImplementedError

    def save(self, classification: Classification) -> None:
        """Keep a classification as the latest one of its vulnerability."""
        raise NotImplementedError
