import json
from dataclasses import dataclass
from hashlib import sha256
from typing import Self

from langchain_core.messages import BaseMessage, HumanMessage, SystemMessage
from langchain_core.utils.function_calling import convert_to_openai_tool

from agent.advisories import Advisory
from agent.assistant.classification_answer import ClassificationAnswer
from agent.assistant.classification_instructions import CLASSIFICATION_INSTRUCTIONS
from agent.assistant.storable_text import storable_text


@dataclass(frozen=True)
class ClassificationRequest:
    """What to ask the model about one vulnerability.

    The messages hold the classification instructions and the vulnerability data only, never
    anything about the servers (#64, SEC-04). `fingerprint` is the SHA-256 of everything the
    model is shown, the messages and the ClassificationAnswer tool (#65). A new fingerprint
    means the question changed, so it is asked again.

    A round asks lower groups first, such as new vulnerabilities before those that are only in
    KEV (12/16, #49). The group is not shown to the model, so it is not in the fingerprint.
    """

    advisory_id: str
    fingerprint: str
    messages: tuple[BaseMessage, ...]
    group: int = 0

    @classmethod
    def about(cls, advisory: Advisory, group: int = 0) -> Self:
        """The question about a published record: its id, aliases, ecosystem, package and summary.

        The record goes in the user message as one JSON value, so the model reads it as data
        (SEC-06). Its references, affected ranges and versions are not sent: the answer is about
        the kind of vulnerability, and matching is code's. So a change to them alone does not
        ask it again. Aliases are sorted, as their order in OSV means nothing. The ecosystem is
        given without its release (Debian, not Debian:12), so a record asks the same question
        whichever releases the servers run.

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
                "data": data,
                # The tool as the providers are sent it: its name, description and parameters.
                "answer": convert_to_openai_tool(ClassificationAnswer),
            },
            ensure_ascii=False,
            sort_keys=True,
        )
        messages = (SystemMessage(CLASSIFICATION_INSTRUCTIONS), HumanMessage(data))
        return cls(advisory_id, sha256(shown.encode()).hexdigest(), messages, group)
