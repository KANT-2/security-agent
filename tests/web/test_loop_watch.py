"""One event loop carries every conversation, shell and page: what stops it is told in the log."""

import asyncio
import logging
import time

from agent.web import loop_watch


def test_the_log_tells_when_the_loop_was_held_up_and_when_it_answers_again(monkeypatch, caplog):
    monkeypatch.setattr(loop_watch, "BEAT_SECONDS", 0.02)
    monkeypatch.setattr(loop_watch, "STUCK_SECONDS", 0.2)
    caplog.set_level(logging.WARNING, loop_watch.__name__)

    async def serve():
        async with loop_watch.LoopWatch().watching():
            await asyncio.sleep(0.3)
            assert caplog.messages == []
            time.sleep(0.8)  # noqa: ASYNC251 - the mistake it is there to find
            await asyncio.sleep(0.2)

    asyncio.run(serve())
    # Told once, however long it lasted.
    held, again = caplog.messages
    assert held.startswith("The web server is held up at ")
    assert again.startswith("The web server answers again after ")
