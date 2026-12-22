import asyncio
import posixpath
import re

from agent.access import CommandResult, OperatingSystem, Target, commands
from agent.packages.inventory import Inventory
from agent.packages.library_search import LibrarySearch
from agent.packages.package import Package
from agent.packages.package_collector import PackageCollector
from agent.packages.root_library_names import with_root_names
from agent.results import UnknownError, UnknownReason

# Where distribution packages install gems: Debian's and Ubuntu's ruby-* packages, Red Hat's and
# SUSE's rubygem-* packages. Their package managers list those, and the distribution's data covers
# them (VUL-04).
_DISTRIBUTION_PLACES = re.compile(
    r"/usr/(share/rubygems-integration|lib/[^/]+/rubygems-integration|share/gems|lib64/ruby)/.*"
)
# Where Debian, Ubuntu and Alpine keep their Ruby's own gems. On Alpine `gem install` installs
# there too: a gem whose .gem file is in the cache, which only `gem install` keeps, is not the
# distribution's.
_RUBY_PLACE = re.compile(r"/usr/lib/ruby/.*")
# A gem's version as it is in file names: RubyGems writes a hyphen in a version as ".pre.".
_VERSION = re.compile(r"[0-9]+(\.[0-9A-Za-z]+)*")
_NAME = re.compile(r"[A-Za-z0-9._-]+")
# A platform starts with its CPU or a word such as java, never with a digit.
_PLATFORM = re.compile(r"[A-Za-z]")


class RubyCollector(PackageCollector):
    name = "ruby"
    label = "Ruby gems"

    async def collect(self, target: Target, system: OperatingSystem) -> Inventory:
        """Search the server's library roots, including every Bundler vendor/bundle (VUL-03).

        Leave out gems installed by the distribution (VUL-04). Report each place that could not be
        searched as an INCOMPLETE unknown. In folders the scan account may not read, look for
        names as root if the user allowed it (SRV-05).
        """
        roots = target.server.library_roots
        result = await target.session.run(commands.find_ruby_packages(roots))
        # In threads: a large server's output takes seconds to read, and the web page answers
        # meanwhile.
        search = await asyncio.to_thread(LibrarySearch.parse, result.stdout)
        if search.denied:
            search = await with_root_names(target, search, lambda path: path.endswith(".gemspec"))
        return await asyncio.to_thread(self._inventory, roots, result, search)

    def _inventory(
        self, roots: tuple[str, ...], result: CommandResult, search: LibrarySearch
    ) -> Inventory:
        if result.exit_code not in (0, 124) and not search.searched:
            detail = f"the search exited with {result.exit_code}"
            raise UnknownError(self.label, UnknownReason.COLLECTION_FAILED, detail)
        packages = set()
        for line in search.found:
            path, _, cached = line.partition("\t")
            if _DISTRIBUTION_PLACES.fullmatch(path):
                continue
            if _RUBY_PLACE.fullmatch(path) and cached.strip() != "cache":
                continue
            if package := _package(path):
                packages.add(package)
        unknowns = search.unknowns(self.label, roots, result.exit_code)
        return Inventory(tuple(sorted(packages, key=_order)), unknowns)


def _package(path: str) -> Package | None:
    """The gem a specification file belongs to, such as nokogiri-1.15.4-x86_64-linux.gemspec in
    <home>/specifications or <home>/specifications/default. The location is <home>.

    Names may hold hyphens and digits, and a platform may follow the version. The version is the
    first part after a hyphen that is one, followed by nothing or by a platform, which starts with
    a letter (x86_64-linux, java, arm64-darwin-22).
    """
    folder, file = posixpath.split(path)
    if posixpath.basename(folder) == "default":
        folder = posixpath.dirname(folder)
    if posixpath.basename(folder) != "specifications" or not file.endswith(".gemspec"):
        return None
    parts = file.removesuffix(".gemspec").split("-")
    for split in range(1, len(parts)):
        version, platform = parts[split], "-".join(parts[split + 1 :])
        if not _VERSION.fullmatch(version) or (platform and not _PLATFORM.match(platform)):
            continue
        name = "-".join(parts[:split])
        if not _NAME.fullmatch(name):
            return None
        return Package("RubyGems", name, version, posixpath.dirname(folder))
    return None


def _order(package: Package) -> tuple[str, str, str]:
    return package.name, package.version, package.location or ""
