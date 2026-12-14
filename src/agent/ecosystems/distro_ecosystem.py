from agent.access import OperatingSystem
from agent.ecosystems.ecosystem import Ecosystem


class DistroEcosystem(Ecosystem):
    """A Linux distribution. `distro_ids` are the ID values in /etc/os-release."""

    def __init__(self, name: str, *distro_ids: str) -> None:
        self.name, self.distro_ids = name, distro_ids

    def osv_names(self, system: OperatingSystem) -> tuple[str, ...]:
        """The OSV ecosystems for this release, e.g. Debian:12.

        Raises UnknownError with NO_ADVISORY_DATA for a release without data. Never substitute a
        similar release or distribution (VUL-02).
        """
        raise NotImplementedError

    def compare(self, first: str, second: str) -> int:
        raise NotImplementedError

    def normalize(self, package: str) -> str:
        """Map binary names to the source names used in OSV, e.g. linux-signed-amd64 to linux."""
        raise NotImplementedError
