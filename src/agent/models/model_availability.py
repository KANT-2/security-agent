"""Share the OpenAI model list across all requests of one web process."""

import asyncio
import logging
import os
from contextlib import asynccontextmanager

import httpx

log = logging.getLogger(__name__)
REFRESH_SECONDS = 300


class ModelAvailability:
    def __init__(self) -> None:
        self._openai: set[str] | None = None

    def available(self, spec: str) -> bool | None:
        provider, _, model = spec.partition(":")
        if provider != "openai":
            return True
        if self._openai is None:
            return None
        return model in self._openai

    async def refresh(self, client: httpx.AsyncClient) -> None:
        try:
            response = await client.get("/v1/models")
            if response.status_code == 401:
                self._openai = set()
                return
            response.raise_for_status()
            data = response.json()["data"]
            if not isinstance(data, list):
                raise TypeError
            ids = {item["id"] for item in data}
            if not all(isinstance(item, str) and item for item in ids):
                raise ValueError
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            log.warning("Could not refresh the OpenAI model list. Keeping the previous result.")
            return
        self._openai = ids

    async def _poll(self, client: httpx.AsyncClient) -> None:
        while True:
            await asyncio.sleep(REFRESH_SECONDS)
            await self.refresh(client)

    @asynccontextmanager
    async def lifespan(self, app):
        key = os.getenv("OPENAI_API_KEY")
        if not key:
            yield
            return
        async with httpx.AsyncClient(
            base_url="https://api.openai.com",
            headers={"Authorization": f"Bearer {key}"},
            timeout=8,
        ) as client:
            await self.refresh(client)
            async with asyncio.TaskGroup() as tasks:
                task = tasks.create_task(self._poll(client))
                try:
                    yield
                finally:
                    task.cancel()
