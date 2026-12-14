"""Facts about a server that checks can ask for (CHK-01, CHK-02). Probes only read.

Other code depends only on Probe. Each *_probe.py file handles one kind of fact.
To add one, implement Probe in a new file and add it to PROBES in registry.py.
"""

from agent.probes.observation import Observation
from agent.probes.probe import Probe
from agent.probes.registry import PROBES, get_probe

__all__ = ["PROBES", "Observation", "Probe", "get_probe"]
