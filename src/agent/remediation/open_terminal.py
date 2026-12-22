import asyncio
from dataclasses import dataclass, field
from uuid import UUID

from agent.access import WorkSession, WorkTerminal
from agent.remediation.terminal_end import TerminalEnd
from agent.servers import WorkAccount


@dataclass
class OpenTerminal:
    """A shell that is open now, and whose it is (REM-02)."""

    id: UUID
    actor: int
    account: WorkAccount
    session: WorkSession
    terminal: WorkTerminal
    typed_at: float
    # Whether the page began to read it. Only one may: what is read is gone.
    read: bool = False
    end: TerminalEnd | None = None
    ending: asyncio.Event = field(default_factory=asyncio.Event)
