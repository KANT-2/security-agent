"""HTTP delivery shared by the Slack and webhook channels."""

import logging
from typing import Any

import httpx

from agent.notify.notification_error import NotificationError

TIMEOUT_SECONDS = 10

# httpx logs full request URLs at INFO. Webhook URLs are secrets, so silence it.
logging.getLogger("httpx").setLevel(logging.WARNING)


async def post_json(label: str, url: str, payload: dict[str, Any]) -> None:
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT_SECONDS) as client:
            response = await client.post(url, json=payload)
    except (httpx.HTTPError, httpx.InvalidURL) as error:
        raise NotificationError(f"{label} delivery failed: {type(error).__name__}") from None
    # Redirects count as failures: never send vulnerability data to an unconfigured host.
    if not response.is_success:
        raise NotificationError(f"{label} delivery failed: HTTP {response.status_code}")
