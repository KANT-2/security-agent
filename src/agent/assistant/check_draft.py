import asyncio
from contextvars import ContextVar
from dataclasses import dataclass, field

from agent.assistant.check_writing_request import CheckWritingRequest
from agent.checks import Check


@dataclass
class CheckDraft:
    """What the tools did in one run of writing a check (AGT-05).

    Code reads it once the run ends: the model saying it wrote a check does not make one. The
    tools hold `lock`, as one reply can call them several times at once.
    """

    request: CheckWritingRequest
    saved: Check | None = None
    needs: list[str] = field(default_factory=list)
    tries: int = 0
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


# The draft of the run going on now, set by CheckWriter. The model never chooses it.
CURRENT_DRAFT: ContextVar[CheckDraft | None] = ContextVar("current_draft", default=None)
