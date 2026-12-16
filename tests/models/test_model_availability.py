import asyncio

import httpx

from agent.models import ModelAvailability


def test_openai_refresh_recovers_without_losing_the_last_good_list():
    responses = iter(
        [
            (503, {}),
            (200, {"data": [{"id": "one"}]}),
            (429, {}),
            (200, {"data": [{}]}),
            (200, {"data": [{"id": "two"}]}),
            (401, {}),
        ]
    )

    def reply(request):
        status, data = next(responses)
        return httpx.Response(status, json=data)

    async def check():
        models = ModelAvailability()
        async with httpx.AsyncClient(
            base_url="https://example.org", transport=httpx.MockTransport(reply)
        ) as client:
            await models.refresh(client)
            assert models.available("openai:one") is None
            assert models.available("openai_compatible:one")
            for _ in range(3):
                await models.refresh(client)
                assert models.available("openai:one")
                assert not models.available("openai:two")
            await models.refresh(client)
            assert not models.available("openai:one")
            assert models.available("openai:two")
            await models.refresh(client)
            assert not models.available("openai:two")

    asyncio.run(check())


def test_lifespan_polls_again_and_stops_on_shutdown(monkeypatch):
    from agent.models import model_availability

    async def check():
        models = ModelAvailability()
        refreshed = asyncio.Event()
        calls = []

        async def refresh(client):
            calls.append(client)
            if len(calls) == 2:
                refreshed.set()

        monkeypatch.setenv("OPENAI_API_KEY", "test")
        monkeypatch.setattr(model_availability, "REFRESH_SECONDS", 0.01)
        monkeypatch.setattr(models, "refresh", refresh)
        async with models.lifespan(None):
            assert len(calls) == 1
            await asyncio.wait_for(refreshed.wait(), timeout=2)
        assert calls[0] is calls[1]
        assert calls[0].is_closed

    asyncio.run(check())
