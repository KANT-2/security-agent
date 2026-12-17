from enum import StrEnum


class AdvisoryEventKind(StrEnum):
    """What happened that may bring new vulnerabilities to the registered servers (#63, AGT-05).

    The kinds are handled the same way. The kind only tells the administrator why classification
    ran. It is not agent.assistant.EventKind, which names the events of a chat turn.
    """

    # The vulnerability data was updated, and the stored snapshots were judged again (CHK-06).
    ADVISORIES_CHANGED = "advisories_changed"
    # The snapshots were collected again on schedule (OPS-01).
    SCHEDULED_COLLECTION = "scheduled_collection"
    # A server was registered, or collected again because a user asked (12/16 decision on #49).
    SERVER_CHANGED = "server_changed"
