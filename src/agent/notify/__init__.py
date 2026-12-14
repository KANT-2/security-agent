"""Notification delivery.

Other code depends only on NotificationChannel. Each *_channel.py file handles one channel.
To add one, implement NotificationChannel in a new file and add it to CHANNELS in registry.py.
Never put webhook URLs or passwords in error messages or logs.
"""

from agent.notify.notification import Notification
from agent.notify.notification_channel import NotificationChannel
from agent.notify.notification_error import NotificationError
from agent.notify.registry import CHANNELS, available_channels, get_channel, send_all

__all__ = [
    "CHANNELS",
    "Notification",
    "NotificationChannel",
    "NotificationError",
    "available_channels",
    "get_channel",
    "send_all",
]
