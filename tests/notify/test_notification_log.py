from datetime import UTC, datetime, timedelta

import psycopg
import pytest

from agent.notify import (
    Delivery,
    NotificationItem,
    NotificationItemKind,
    NotificationLog,
    SentNotification,
)

NOW = datetime.now(UTC).replace(microsecond=0)
ITEMS = (
    NotificationItem("web1", NotificationItemKind.FINDING, "CVE-2024-6387 Debian:12/openssh"),
    NotificationItem("db1", NotificationItemKind.UNKNOWN, "db1 host_key_mismatch"),
)


@pytest.fixture
def log(database, empty_database):
    return NotificationLog(database)


def test_each_channel_records_whether_it_was_sent(database, log):
    log.record([Delivery("email"), Delivery("slack", "NotificationError")], ITEMS, NOW)
    log.record([Delivery("email")], (), NOW + timedelta(minutes=1))
    assert NotificationLog(database).recent() == [
        SentNotification(NOW + timedelta(minutes=1), Delivery("email")),
        SentNotification(NOW, Delivery("slack", "NotificationError"), ITEMS),
        SentNotification(NOW, Delivery("email"), ITEMS),
    ]
    assert not log.recent()[1].delivery.sent


def test_no_body_address_or_error_message_is_kept(database):
    """Only the channel's name, the error's type and the items' keys (OPS-02)."""
    with database.transaction() as connection:
        columns = connection.execute(
            "SELECT table_name, column_name FROM information_schema.columns"
            " WHERE table_name IN ('notifications', 'notification_items')"
            " ORDER BY table_name, ordinal_position"
        ).fetchall()
    assert columns == [
        ("notification_items", "notification_id"),
        ("notification_items", "sent_at"),
        ("notification_items", "seq"),
        ("notification_items", "server"),
        ("notification_items", "item_kind"),
        ("notification_items", "item_key"),
        ("notifications", "id"),
        ("notifications", "sent_at"),
        ("notifications", "channel"),
        ("notifications", "outcome"),
        ("notifications", "error_kind"),
    ]


def test_notifications_go_to_the_partition_of_their_month(database, log):
    this_month = NOW.replace(day=1, hour=12)
    last_month = (this_month - timedelta(days=1)).replace(day=1)
    for at in (last_month, this_month):
        log.record([Delivery("email")], ITEMS, at)
    with database.transaction() as connection:
        for table in ("notifications", "notification_items"):
            months = connection.execute(
                f"SELECT DISTINCT tableoid::regclass::text FROM {table}"
            ).fetchall()
            assert sorted(m for (m,) in months) == [
                f"{table}_y{at:%Y}m{at:%m}" for at in (last_month, this_month)
            ]


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE notifications SET outcome = 'sent'",
        "DELETE FROM notifications",
        "UPDATE notification_items SET item_key = 'x'",
        "DELETE FROM notification_items",
    ],
)
def test_app_cannot_change_or_delete_the_record(database, log, statement):
    log.record([Delivery("email", "NotificationError")], ITEMS, NOW)
    with pytest.raises(psycopg.errors.InsufficientPrivilege), database.transaction() as c:
        c.execute(statement)


def test_time_without_a_partition_raises_the_database_error(log):
    with pytest.raises(psycopg.errors.CheckViolation, match="partition"):
        log.record([Delivery("email")], ITEMS, NOW + timedelta(days=400))
