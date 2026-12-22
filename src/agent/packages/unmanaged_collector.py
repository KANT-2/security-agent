from collections import defaultdict

from agent.access import OperatingSystem, Target, commands
from agent.packages.inventory import Inventory
from agent.packages.package_collector import PackageCollector
from agent.results import Unknown, UnknownError, UnknownReason

# What reports call the entries of /opt, /usr/local/bin and /usr/local/sbin that no package owns.
UNMANAGED = "software outside package managers"

# How reports name each kind of software the listing prints.
_SUBJECTS = {
    "unmanaged": UNMANAGED,
    "containers": "containers and images",
    "snap": "snap packages",
    "flatpak": "flatpak apps",
}

_RUNTIMES = {
    "/var/lib/docker": "Docker",
    "/var/lib/containers": "Podman",
    "/run/containerd/containerd.sock": "containerd",
}


class UnmanagedCollector(PackageCollector):
    name = "unmanaged"
    label = "Software outside package managers"

    async def collect(self, target: Target, system: OperatingSystem) -> Inventory:
        """Report the software no package manager installed, which nothing here checks (CHK-07).

        Only names are read: entries of /opt, /usr/local/bin and /usr/local/sbin that no package
        owns, container runtimes, snaps and flatpaks. Each kind is one not-covered entry, and no
        package is listed.
        """
        result = await target.session.run(commands.list_unmanaged_software())
        if result.exit_code != 0:
            detail = f"the listing exited with {result.exit_code}"
            raise UnknownError(self.label, UnknownReason.COLLECTION_FAILED, detail)
        found: dict[str, set[str]] = defaultdict(set)
        for line in result.stdout.split("\n"):
            kind, _, name = line.partition("\t")
            if kind in _SUBJECTS and (shown := _shown(kind, name)):
                found[kind].add(shown)
        return Inventory(
            unknowns=tuple(
                Unknown(_SUBJECTS[kind], UnknownReason.NOT_COVERED, ", ".join(sorted(names)))
                for kind, names in sorted(found.items())
            )
        )


def _shown(kind: str, name: str) -> str:
    """A name as reports show it, or "" to leave it out. Servers write names: keep them printable."""
    name = "".join(character for character in name if character.isprintable()).strip()
    if kind == "containers":
        return _RUNTIMES.get(name, "")
    if kind == "snap":
        # Snaps are kept as <name>_<revision>.snap.
        return name.removesuffix(".snap").rpartition("_")[0] or name
    return name[:200]
