import json
from dataclasses import dataclass
from hashlib import sha256
from typing import Self

from agent.advisories import Advisory
from agent.assistant.classification_answer import ClassificationAnswer
from agent.assistant.classification_instructions import CLASSIFICATION_INSTRUCTIONS
from agent.assistant.task_agent import task_input
from agent.storage import storable_text


@dataclass(frozen=True)
class ClassificationRequest:
    """What to ask the model about one vulnerability.

    `data` is the vulnerability data the task agent is given as the input, never anything about
    the servers (#64, SEC-04). `fingerprint` is the SHA-256 of what the classification task shows
    the model: its instructions, the data as the task agent wraps it, and the schema of
    ClassificationAnswer (12/18 decision on #124). What the task agent adds for every task or
    for one model, such as TASK_ROLE or the answer tool, is left out, so neither another task nor
    another model asks again. A new fingerprint means the question changed, so it is asked
    again.

    A round asks lower groups first, such as new vulnerabilities before those that are only in
    KEV (12/16, #49). The group is not shown to the model, so it is not in the fingerprint.
    """

    advisory_id: str
    fingerprint: str
    data: str
    group: int = 0

    @property
    def data_fingerprint(self) -> str:
        """The SHA-256 of the vulnerability data alone, without the instructions or the answer.

        It tells whether a record changed since an administrator set its answer: fixing the
        instructions or the answer's shape changes the fingerprint, but not this (proposal).
        """
        return sha256(self.data.encode()).hexdigest()

    @classmethod
    def about(cls, advisory: Advisory, group: int = 0) -> Self:
        """The question about a published record: its id, aliases, ecosystem, package and summary.

        The record is one JSON value, which the task agent sends as data (SEC-06). Its
        references, affected ranges and versions are not sent: the answer is about the kind of
        vulnerability, and matching is code's. So a change to them alone does not ask it again.
        Aliases are sorted, as their order in OSV means nothing. The ecosystem is given without
        its release (Debian, not Debian:12), so a record asks the same question whichever
        releases the servers run.

        Each NUL and lone surrogate in the record becomes U+FFFD, in the id too, as the history
        keeps it. OSV JSON can hold them: a lone surrogate cannot be sent, and NUL in the id
        cannot be saved, so one such record would stop the whole event from being classified.
        """
        advisory_id = storable_text(advisory.id)
        data = json.dumps(
            {
                "id": advisory_id,
                "aliases": sorted(storable_text(alias) for alias in advisory.aliases),
                "ecosystem": storable_text(advisory.ecosystem.partition(":")[0]),
                "package": storable_text(advisory.package),
                "summary": storable_text(advisory.summary),
            },
            ensure_ascii=False,
        )
        shown = json.dumps(
            {
                "instructions": CLASSIFICATION_INSTRUCTIONS,
                "input": task_input(data),
                "answer": ClassificationAnswer.model_json_schema(),
            },
            ensure_ascii=False,
            sort_keys=True,
        )
        return cls(advisory_id, sha256(shown.encode()).hexdigest(), data, group)
