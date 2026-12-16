from collections.abc import Sequence

from agent.notify.delivery import Delivery


class NotificationError(RuntimeError):
    """The notification could not be delivered.

    `deliveries` tells, channel by channel, which ones failed and which still went out.
    """

    def __init__(self, *args: object, deliveries: Sequence[Delivery] = ()) -> None:
        super().__init__(*args)
        self.deliveries = tuple(deliveries)
