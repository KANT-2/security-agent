"""Everything collected from a server at one time (CHK-06).

The Collector is the only part that reads from servers. Verdicts are reached from snapshots, so new
vulnerability data can be matched again without connecting (VUL-06).
"""

from agent.snapshots.collector import Collector
from agent.snapshots.snapshot import Snapshot
from agent.snapshots.snapshot_store import SnapshotStore

__all__ = ["Collector", "Snapshot", "SnapshotStore"]
