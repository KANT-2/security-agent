from pathlib import Path

from agent.results import ServerReport


class ReportStore:
    """The latest results of each server, to tell new ones from known ones (VUL-06)."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def only_new(self, report: ServerReport) -> ServerReport:
        """Return the report without the findings and check results that were saved before."""
        raise NotImplementedError

    def save(self, report: ServerReport) -> None:
        """Replace the saved results of a server.

        Forget results that are resolved, but keep those the new report could not check.
        """
        raise NotImplementedError
