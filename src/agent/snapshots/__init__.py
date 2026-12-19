"""Everything collected from a server at one time (CHK-06).

The Collector is the only part that reads from servers. Verdicts are reached from snapshots, so new
vulnerability data can be matched again without connecting (VUL-06). A snapshot is trusted until
the server shows it may have changed since: a login, changed packages or a boot.
"""

from agent.snapshots.collector import Collector
from agent.snapshots.server_change import ServerChange
from agent.snapshots.server_change_kind import ServerChangeKind
from agent.snapshots.snapshot import Snapshot
from agent.snapshots.snapshot_store import SnapshotStore

__all__ = ["Collector", "ServerChange", "ServerChangeKind", "Snapshot", "SnapshotStore"]
