"""The available collectors and how to select them."""

from agent.access import OperatingSystem
from agent.packages.apk_collector import ApkCollector
from agent.packages.container_collector import ContainerCollector
from agent.packages.dotnet_collector import DotnetCollector
from agent.packages.dpkg_collector import DpkgCollector
from agent.packages.hand_installed_collector import HandInstalledCollector
from agent.packages.java_collector import JavaCollector
from agent.packages.npm_collector import NpmCollector
from agent.packages.package_collector import PackageCollector
from agent.packages.php_collector import PhpCollector
from agent.packages.program_collector import ProgramCollector
from agent.packages.python_collector import PythonCollector
from agent.packages.rpm_collector import RpmCollector
from agent.packages.ruby_collector import RubyCollector
from agent.packages.unmanaged_collector import UnmanagedCollector

COLLECTORS: dict[str, PackageCollector] = {
    collector.name: collector
    for collector in (
        DpkgCollector(),
        RpmCollector(),
        ApkCollector(),
        PythonCollector(),
        NpmCollector(),
        RubyCollector(),
        PhpCollector(),
        DotnetCollector(),
        ProgramCollector(),
        JavaCollector(),
        HandInstalledCollector(),
        ContainerCollector(),
        UnmanagedCollector(),
    )
}


def collectors_for(system: OperatingSystem) -> list[PackageCollector]:
    return [collector for collector in COLLECTORS.values() if collector.supports(system)]
