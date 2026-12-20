from pydantic import BaseModel


class UserSettings(BaseModel):
    """The settings page of the page's user (WEB-01), with what they change.

    `receive_results` is whether scheduled scan results are posted in the user's main
    conversation (WEB-02). `channels` are the notification channels that tell them too, and
    `interval_hours` how often this server scans, None when it runs no scheduled scans: with
    nobody receiving results and no channel, the scan waits (OPS-01). `others_receive` is whether
    another user receives them, so that turning them off here does not stop the scan.
    """

    receive_results: bool
    others_receive: bool
    channels: list[str]
    interval_hours: float | None
