import re
from collections.abc import Callable

from agent.ecosystems.composer_version import compare_composer
from agent.ecosystems.ecosystem import Ecosystem
from agent.ecosystems.npm_version import compare_npm
from agent.ecosystems.nuget_version import compare_nuget
from agent.ecosystems.pypi_version import compare_pypi
from agent.ecosystems.rubygems_version import compare_rubygems
from agent.ecosystems.semantic_version import compare_semantic

_COMPARE: dict[str, Callable[[str, str], int]] = {
    "PyPI": compare_pypi,
    "npm": compare_npm,
    "RubyGems": compare_rubygems,
    "Packagist": compare_composer,
    "NuGet": compare_nuget,
    "Go": compare_semantic,
    "crates.io": compare_semantic,
}
# Registries whose names do not tell case apart: Packagist's vendor/name and NuGet's IDs.
_ANY_CASE = frozenset({"Packagist", "NuGet"})


class LanguageEcosystem(Ecosystem):
    """A language package registry."""

    def __init__(self, name: str) -> None:
        self.name = name

    def compare(self, first: str, second: str) -> int:
        return _COMPARE[self.name](first, second)

    def normalize(self, package: str) -> str:
        """PyPI names are compared as PEP 503 normalizes them: Django, django and DJANGO are one.
        Packagist and NuGet names are compared in lower case: Newtonsoft.Json is newtonsoft.json.

        npm and RubyGems names are kept as they are: the registries took upper case, and OSV keeps
        it. Go module paths and crate names are kept too, as programs record them.
        """
        if self.name == "PyPI":
            return re.sub(r"[-_.]+", "-", package).lower()
        if self.name in _ANY_CASE:
            return package.lower()
        return package
