from dataclasses import dataclass


@dataclass(frozen=True)
class WrittenSummary:
    """A model's summary of results, or a note on why there is none (WEB-02).

    `spec` is the model that wrote it, as '<provider>:<model ID>'.
    """

    text: str = ""
    note: str = ""
    spec: str | None = None
