from collections.abc import Iterable

from agent.notify import Notification
from agent.results import ServerReport


def build_alert(new_reports: Iterable[ServerReport]) -> Notification | None:
    """Summarize new results in one notification, or return None if there are none.

    Malicious packages come first (VUL-05). Mention servers that could not be checked (OPS-01).
    """
    raise NotImplementedError
