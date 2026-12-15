import hashlib
import json
from typing import Any

from agent.advisories import Advisory
from agent.assistant.classification import Classification
from agent.assistant.classification_store import ClassificationStore
from agent.assistant.classified_event import ClassifiedEvent
from agent.assistant.classifier_prompt import CLASSIFIER_PROMPT
from agent.assistant.failure_kind import FailureKind
from agent.assistant.model_failure_error import ModelFailureError
from agent.assistant.refusal import refusal_reason
from agent.assistant.triage import Triage
from agent.assistant.unclassified import Unclassified
from agent.models import create_model
from agent.scan import Event

ANSWER: dict[str, Any] = {
    "title": "classify",
    "description": "Record what the vulnerability needs besides matching package versions.",
    "type": "object",
    "properties": {
        "triage": {"type": "string", "enum": [triage.value for triage in Triage]},
        "reason": {"type": "string", "description": "One sentence."},
    },
    "required": ["triage", "reason"],
}


class Classifier:
    """Sorts vulnerabilities with the model the user picked. There is no default model (MDL-01).

    The model sees the public advisory and nothing about servers (SEC-04), and it only decides
    whether a check should be written. Affected versions are matched by code (AGT-03).
    It never falls back to another model or to a default answer (MDL-04).
    """

    def __init__(self, model: str, store: ClassificationStore) -> None:
        self._model = create_model(model).with_structured_output(ANSWER, include_raw=True)
        self._store = store

    async def classify(self, advisory: Advisory) -> Classification:
        """Sort one vulnerability, or return how it was sorted before if nothing shown changed.

        Raises ModelFailureError if the model refuses, fails or gives no valid answer. Nothing is
        kept then, so the next call asks again.
        """
        description = _describe(advisory)
        fingerprint = _fingerprint(description)
        earlier = self._store.get(advisory.id)
        if earlier is not None and earlier.fingerprint == fingerprint:
            return earlier
        messages = [("system", CLASSIFIER_PROMPT), ("user", description)]
        try:
            answer = await self._model.ainvoke(messages)
        except Exception as error:
            reason = f"{type(error).__name__}: {error}"
            raise ModelFailureError(FailureKind.ERROR, reason) from error
        refusal = refusal_reason(answer["raw"])
        if refusal is not None:
            raise ModelFailureError(FailureKind.REFUSAL, refusal)
        try:
            parsed = answer["parsed"]
            triage, reason = Triage(parsed["triage"]), str(parsed["reason"])
        except (KeyError, TypeError, ValueError) as error:
            reason = "The answer is not one of the choices"
            raise ModelFailureError(FailureKind.ERROR, reason) from error
        classification = Classification(advisory.id, triage, reason, fingerprint)
        self._store.save(classification)
        return classification

    async def classify_event(self, event: Event) -> ClassifiedEvent:
        """Sort each vulnerability of an event once, in the order of the event.

        One refusal or failure does not stop the rest: that vulnerability is returned as
        unclassified with the reason.
        """
        first_records: dict[str, Advisory] = {}
        for advisory in event.advisories:
            first_records.setdefault(advisory.id, advisory)
        classifications: list[Classification] = []
        unclassified: list[Unclassified] = []
        for advisory in first_records.values():
            try:
                classifications.append(await self.classify(advisory))
            except ModelFailureError as failure:
                unclassified.append(Unclassified(advisory.id, failure.kind, failure.reason))
        return ClassifiedEvent(event, tuple(classifications), tuple(unclassified))


def _describe(advisory: Advisory) -> str:
    """The public fields of an advisory as JSON, so the model reads them as data (SEC-06)."""
    return json.dumps(
        {
            "id": advisory.id,
            "aliases": list(advisory.aliases),
            "ecosystem": advisory.ecosystem,
            "package": advisory.package,
            "summary": advisory.summary,
            "malicious": advisory.malicious,
        },
        ensure_ascii=False,
    )


def _fingerprint(description: str) -> str:
    """Everything the model is shown: a change to the prompt also sorts vulnerabilities again."""
    return hashlib.sha256(f"{CLASSIFIER_PROMPT}\n{description}".encode()).hexdigest()
