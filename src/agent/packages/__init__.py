"""Installed packages of a server.

Other code depends only on PackageCollector. Each *_collector.py file handles one package manager.
To add one, implement PackageCollector in a new file and add it to COLLECTORS in registry.py.
"""

from agent.packages.container_collector import CONTAINER
from agent.packages.installed_package import InstalledPackage
from agent.packages.inventory import Inventory
from agent.packages.outside_package import PROGRAM, OutsidePackage
from agent.packages.package import Package
from agent.packages.package_collector import PackageCollector
from agent.packages.package_services import is_kernel, is_library, services_of
from agent.packages.registry import COLLECTORS, collectors_for
from agent.packages.root_library_names import library_names_request
from agent.packages.unmanaged_collector import UNMANAGED

__all__ = [
    "COLLECTORS",
    "CONTAINER",
    "PROGRAM",
    "UNMANAGED",
    "InstalledPackage",
    "Inventory",
    "OutsidePackage",
    "Package",
    "PackageCollector",
    "collectors_for",
    "is_kernel",
    "is_library",
    "library_names_request",
    "services_of",
]
