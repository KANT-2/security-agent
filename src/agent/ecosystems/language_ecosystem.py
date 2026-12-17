import re
from collections.abc import Callable

from agent.ecosystems.ecosystem import Ecosystem
from agent.ecosystems.npm_version import compare_npm
from agent.ecosystems.pypi_version import compare_pypi

_COMPARE: dict[str, Callable[[str, str], int]] = {"PyPI": compare_pypi, "npm": compare_npm}


class LanguageEcosystem(Ecosystem):
    """A language package registry."""

    def __init__(self, name: str) -> None:
        self.name = name

    def compare(self, first: str, second: str) -> int:
        return _COMPARE[self.name](first, second)

    def normalize(self, package: str) -> str:
        """PyPI names are compared as PEP 503 normalizes them: Django, django and DJANGO are one.

        npm names are kept as they are: the registry once took upper case, and OSV keeps it.
        """
        if self.name == "PyPI":
            return re.sub(r"[-_.]+", "-", package).lower()
        return package
