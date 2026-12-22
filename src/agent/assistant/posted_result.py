from dataclasses import dataclass

from pydantic import TypeAdapter

from agent.results import ServerReport
from agent.scan import build_alert


@dataclass(frozen=True)
class PostedResult:
    """What a scan or a scheduled job posted in a main conversation (WEB-02).

    Code made everything but `summary`: `reports` hold what the scan's alert told, and `failure`
    is the error's type when the scheduled scan failed (AGT-03). `summary` is what a model wrote about the
    reports for the user, shown apart from them, and `note` says why there is none.

    `classification` is what classifying new vulnerabilities did, as code wrote it
    (classification_message, AGT-05). It is plain text, shown exactly as it is: no model wrote
    any of it, and the IDs and package names in it come from outside (SEC-06).
    """

    reports: tuple[ServerReport, ...] = ()
    failure: str = ""
    summary: str = ""
    note: str = ""
    classification: str = ""

    def text(self) -> str:
        """The verdicts in words, as code wrote them: what the model is given (not the summary)."""
        if self.classification:
            return self.classification
        if self.failure:
            return f"The scheduled scan failed ({self.failure})."
        alert = build_alert(self.reports)
        if alert is None:
            return "The scheduled scan found nothing new."
        return f"{alert.title}\n\n{alert.body}"

    def to_json(self) -> str:
        return _ADAPTER.dump_json(self).decode()

    @staticmethod
    def from_json(text: str) -> "PostedResult":
        return _ADAPTER.validate_json(text)


_ADAPTER = TypeAdapter(PostedResult)
