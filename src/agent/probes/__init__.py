"""Facts about a server, read as the fact catalog lists them (CHK-01, CHK-02, CHK-06).

Probes only read, and only what a catalog entry names. Checks never call them: the collector in
`snapshots` does, and checks see the snapshot.

Other code depends only on Probe. Each *_probe.py file handles one kind of fact.
To add one, implement Probe in a new file and add it to PROBES in registry.py.
"""

from agent.probes.bind_probe import BIND_MEANINGS
from agent.probes.fact_catalog import FactCatalog
from agent.probes.fact_error import FactError
from agent.probes.fact_spec import FactSpec, Value
from agent.probes.fact_type import FactType
from agent.probes.kernel_probe import KERNEL_MEANINGS
from agent.probes.nginx_probe import NGINX_MEANINGS
from agent.probes.probe import Probe
from agent.probes.registry import PROBES, get_probe
from agent.probes.samba_probe import SAMBA_MEANINGS
from agent.probes.sshd_probe import SSHD_ALIASES
from agent.probes.tomcat_probe import TOMCAT_MEANINGS

__all__ = [
    "BIND_MEANINGS",
    "KERNEL_MEANINGS",
    "NGINX_MEANINGS",
    "PROBES",
    "SAMBA_MEANINGS",
    "SSHD_ALIASES",
    "TOMCAT_MEANINGS",
    "FactCatalog",
    "FactError",
    "FactSpec",
    "FactType",
    "Probe",
    "Value",
    "get_probe",
]
