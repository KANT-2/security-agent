"""The available probes and how to select one."""

from agent.probes.bind_probe import BindProbe
from agent.probes.file_probe import FileProbe
from agent.probes.http_probe import HttpProbe
from agent.probes.kernel_probe import KernelProbe
from agent.probes.nginx_probe import NginxProbe
from agent.probes.probe import Probe
from agent.probes.samba_probe import SambaProbe
from agent.probes.service_probe import ServiceProbe
from agent.probes.sshd_probe import SshdProbe
from agent.probes.tcp_probe import TcpProbe
from agent.probes.tomcat_probe import TomcatProbe

PROBES: dict[str, Probe] = {
    probe.name: probe
    for probe in (
        FileProbe(),
        ServiceProbe(),
        TcpProbe(),
        HttpProbe(),
        SshdProbe(),
        KernelProbe(),
        SambaProbe(),
        NginxProbe(),
        BindProbe(),
        TomcatProbe(),
    )
}


def get_probe(name: str) -> Probe:
    probe = PROBES.get(name)
    if probe is None:
        raise ValueError(f"Unknown probe {name!r}. Available: {', '.join(PROBES)}")
    return probe
