import httpx

from agent.advisories.advisory_error import AdvisoryError


async def limited_get(client: httpx.AsyncClient, url: str, most: int) -> httpx.Response:
    """A response read into memory, but never more than `most` bytes of it (SEC-06).

    Raises AdvisoryError for a larger one, which names nothing of the request.
    """
    async with client.stream("GET", url) as response:
        body = bytearray()
        async for chunk in response.aiter_bytes():
            body += chunk
            if len(body) > most:
                raise AdvisoryError(too_large(most))
    return httpx.Response(response.status_code, content=bytes(body), request=response.request)


def too_large(most: int) -> str:
    return f"The vulnerability data is larger than {most // 1024**2} MiB, so it was not read"
