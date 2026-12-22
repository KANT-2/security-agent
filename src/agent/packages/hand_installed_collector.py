import asyncio
import re
from collections import defaultdict

from agent.access import CommandResult, OperatingSystem, Target, commands
from agent.packages.inventory import Inventory
from agent.packages.library_search import LibrarySearch
from agent.packages.outside_package import PROGRAM, OutsidePackage
from agent.packages.package_collector import PackageCollector
from agent.results import Unknown, UnknownError, UnknownReason

# How the version stands in the text find_known_programs prints for each program. Anything else
# after the numbers, such as the rc1 of a release candidate or the k of OpenSSL 1.1.1k, makes it a
# version NVD's ranges cannot be compared with.
_VERSIONS = {
    "nginx": re.compile(r"nginx/(\d+\.\d+\.\d+)"),
    "httpd": re.compile(r"Apache/(\d+\.\d+\.\d+)"),
    "tomcat": re.compile(r"Apache Tomcat Version (\d+\.\d+\.\d+)"),
    "node": re.compile(r"node\.js/v(\d+\.\d+\.\d+)"),
    "php": re.compile(r"X-Powered-By: PHP/(\d+\.\d+\.\d+)"),
    "postgres": re.compile(r"postgres \(PostgreSQL\) (\d+(?:\.\d+)+)"),
    "mariadb": re.compile(r"(\d+\.\d+\.\d+)-MariaDB.*"),
    "openssl": re.compile(r"OpenSSL (\d+\.\d+\.\d+)"),
}
_UNREADABLE = "unreadable"
# How many programs an entry names before it only counts the rest.
_SHOWN = 10


class HandInstalledCollector(PackageCollector):
    """Well-known programs no package manager installed, such as an nginx or Tomcat in /opt."""

    name = "hand_installed"
    label = "Programs installed by hand"

    async def collect(self, target: Target, system: OperatingSystem) -> Inventory:
        """Search the server's library roots for the programs of commands.find_known_programs
        (CHK-07, #199).

        Each is kept in `outside` with the version its own file states and its path as the origin,
        to be matched against NVD. One that states none that can be compared is not covered, as is
        everything else in /opt, which UnmanagedCollector lists. The programs of one installation,
        such as php and php-fpm, are one entry. Those the account may not read are unknown (CHK-04).
        """
        roots = target.server.library_roots
        result = await target.session.run(commands.find_known_programs(roots))
        # In a thread, as for the other searches.
        return await asyncio.to_thread(self._inventory, roots, result)

    def _inventory(self, roots: tuple[str, ...], result: CommandResult) -> Inventory:
        search = LibrarySearch.parse(result.stdout)
        if result.exit_code not in (0, 124) and not search.searched:
            detail = f"the search exited with {result.exit_code}"
            raise UnknownError(self.label, UnknownReason.COLLECTION_FAILED, detail)
        installed: dict[tuple[str, str, str], str] = {}
        apart: dict[str, list[str]] = defaultdict(list)
        for line in sorted(set(search.found)):
            path, name, told = (*line.split("\t", 2), "", "")[:3]
            if name not in _VERSIONS:
                continue
            if told == _UNREADABLE:
                apart[_UNREADABLE].append(path)
            elif found := _VERSIONS[name].fullmatch(told):
                # /opt/php/bin/php and /opt/php/sbin/php-fpm are one installation.
                folder = path.rsplit("/", 2)[0]
                installed.setdefault((folder, name, found[1]), path)
            else:
                apart["unversioned"].append(path)
        unknowns = search.unknowns(self.label, roots, result.exit_code)
        if denied := apart[_UNREADABLE]:
            detail = f"the scan account may not read {_listed(denied)}"
            unknowns += (Unknown(self.label, UnknownReason.PERMISSION_DENIED, detail),)
        if unversioned := apart["unversioned"]:
            subject = "programs without a version that can be compared"
            unknowns += (Unknown(subject, UnknownReason.NOT_COVERED, _listed(unversioned)),)
        outside = (
            OutsidePackage(PROGRAM, name, version, path)
            for (_, name, version), path in installed.items()
        )
        return Inventory(
            unknowns=unknowns, outside=tuple(sorted(outside, key=lambda p: (p.name, p.origin)))
        )


def _listed(paths: list[str]) -> str:
    shown = ", ".join(paths[:_SHOWN])
    return f"{shown} and {len(paths) - _SHOWN} more" if len(paths) > _SHOWN else shown
