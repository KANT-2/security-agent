import asyncio
import logging
import sys
import threading
import time
import traceback
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from pathlib import Path

BEAT_SECONDS = 0.5
STUCK_SECONDS = 2.0

# The agent's own code, wherever it is installed.
_CODE = f"{Path(__file__).parents[1]}/"

logger = logging.getLogger(__name__)


class LoopWatch:
    """Tells the log what holds up the web server's event loop.

    One loop carries every conversation, shell and page. Work done on it that takes long stops
    them all, and leaves no other trace: the page only sees that nothing answers. A thread looks
    whether the loop still turns, and writes where the agent's code stood when it did not. Only
    files, lines and names of functions: never a value.
    """

    def __init__(self) -> None:
        self._beat = time.monotonic()

    @asynccontextmanager
    async def watching(self) -> AsyncIterator[None]:
        """Watch the running loop for the block."""
        self._beat = time.monotonic()
        over = threading.Event()
        loop_thread = threading.get_ident()
        threading.Thread(target=self._watch, args=(loop_thread, over), daemon=True).start()
        beating = asyncio.create_task(self._beats())
        try:
            yield
        finally:
            over.set()
            beating.cancel()
            with suppress(asyncio.CancelledError):
                await beating

    async def _beats(self) -> None:
        while True:
            self._beat = time.monotonic()
            await asyncio.sleep(BEAT_SECONDS)

    def _watch(self, loop_thread: int, over: threading.Event) -> None:
        stuck_since: float | None = None
        while not over.wait(BEAT_SECONDS):
            beat = self._beat
            if stuck_since is not None and beat != stuck_since:
                logger.warning("The web server answers again after %.0f s", beat - stuck_since)
                stuck_since = None
            if stuck_since is None and time.monotonic() - beat > STUCK_SECONDS:
                stuck_since = beat
                logger.warning("The web server is held up at %s", _place(loop_thread))


def _place(thread: int) -> str:
    """Where the agent's code stands in a thread, the innermost calls last."""
    frames = traceback.extract_stack(sys._current_frames().get(thread))
    places = [
        f"{frame.filename.removeprefix(_CODE)}:{frame.lineno} {frame.name}"
        for frame in frames
        if frame.filename.startswith(_CODE)
    ]
    return " > ".join(places[-4:]) or "code outside the agent"
