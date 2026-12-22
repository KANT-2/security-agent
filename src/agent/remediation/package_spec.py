"""Which package names and versions may be passed to a package manager (#60, SEC-06).

They come from servers, so they are untrusted. Only the characters each ecosystem uses pass, and
nothing may start with a hyphen, which a package manager would read as an option. They are passed
as arguments, never through a shell's parsing.
"""

import re

_DEB = (re.compile(r"[a-z0-9][a-z0-9+.-]*"), re.compile(r"[A-Za-z0-9.+~:-]+"))
_RPM = (re.compile(r"[A-Za-z0-9_+][A-Za-z0-9_.+-]*"), re.compile(r"[A-Za-z0-9._+~^:-]+"))
_APK = (re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*"), re.compile(r"[A-Za-z0-9._-]+"))
_PYPI = (re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*"), re.compile(r"[A-Za-z0-9.!+_-]+"))
_NPM = (
    re.compile(r"(@[a-z0-9~][a-z0-9._~-]*/)?[a-z0-9~][a-z0-9._~-]*"),
    re.compile(r"[A-Za-z0-9.+-]+"),
)
_GEM = (re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*"), re.compile(r"[A-Za-z0-9.-]+"))
_COMPOSER = (
    re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*"),
    re.compile(r"[A-Za-z0-9._+-]+"),
)
_NUGET = (re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*"), re.compile(r"[A-Za-z0-9.+-]+"))
_GO = (re.compile(r"[A-Za-z0-9][A-Za-z0-9._~+/-]*"), re.compile(r"[A-Za-z0-9.+-]+"))
_CRATE = (re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]*"), re.compile(r"[A-Za-z0-9.+-]+"))
# groupId:artifactId. Maven has no command that installs a library on a server, so no command is
# made: a name that passes is only told apart from one with characters no command may get.
_MAVEN = (
    re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*:[A-Za-z0-9_][A-Za-z0-9_.-]*"),
    re.compile(r"[A-Za-z0-9._+~-]+"),
)
_PATTERNS = {
    "Debian": _DEB,
    "Ubuntu": _DEB,
    "Red Hat": _RPM,
    "Rocky Linux": _RPM,
    "AlmaLinux": _RPM,
    "SUSE": _RPM,
    "openSUSE": _RPM,
    "Alpine": _APK,
    "PyPI": _PYPI,
    "npm": _NPM,
    "RubyGems": _GEM,
    "Packagist": _COMPOSER,
    "NuGet": _NUGET,
    "Go": _GO,
    "crates.io": _CRATE,
    "Maven": _MAVEN,
}


def is_safe_package(ecosystem: str, package: str, version: str) -> bool:
    """Whether the package and version of an OSV ecosystem may be put in a command."""
    patterns = _PATTERNS.get(ecosystem.partition(":")[0])
    if patterns is None or version.startswith("-"):
        return False
    name, number = patterns
    return bool(name.fullmatch(package) and number.fullmatch(version))
