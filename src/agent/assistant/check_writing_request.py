import json
import re
from dataclasses import dataclass
from hashlib import sha256
from typing import Self

from agent.advisories import Advisory
from agent.assistant.check_writing_answer import CheckWritingAnswer
from agent.assistant.check_writing_guide import CHECK_WRITING_GUIDE
from agent.assistant.check_writing_instructions import CHECK_WRITING_INSTRUCTIONS
from agent.assistant.classification_request import ClassificationRequest
from agent.assistant.task_agent import task_input
from agent.storage import storable_text

# What a check's name cannot have (CheckStore), such as the colon of RHSA-2024:4312.
_NOT_IN_A_NAME = re.compile(r"[^A-Za-z0-9._-]")
# The most characters of a check's name.
_LONGEST_NAME = 64


@dataclass(frozen=True)
class CheckWritingRequest:
    """What to ask the model to write a check about: one vulnerability (AGT-05 step 4).

    `data` is the record as the classification sends it, never anything about the servers
    (SEC-04). `ids` are the record's id and aliases: the check can be about these alone.
    `check_name` is made from the id by code, so no text in a record can have the model write
    a new version of another check. `fingerprint` is the SHA-256 of the instructions, the
    language, the data and the shape of the answer: a new one means the question changed.
    """

    advisory_id: str
    ids: tuple[str, ...]
    check_name: str
    fingerprint: str
    data: str

    @classmethod
    def about(cls, advisory: Advisory) -> Self:
        advisory_id = storable_text(advisory.id)
        data = ClassificationRequest.about(advisory).data
        shown = json.dumps(
            {
                "instructions": CHECK_WRITING_INSTRUCTIONS,
                "language": CHECK_WRITING_GUIDE,
                "input": task_input(data),
                "answer": CheckWritingAnswer.model_json_schema(),
            },
            ensure_ascii=False,
            sort_keys=True,
        )
        return cls(
            advisory_id,
            tuple(dict.fromkeys((advisory_id, *map(storable_text, advisory.aliases)))),
            f"auto-{_NOT_IN_A_NAME.sub('-', advisory_id)}"[:_LONGEST_NAME],
            sha256(shown.encode()).hexdigest(),
            data,
        )
