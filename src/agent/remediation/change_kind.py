from enum import StrEnum


class ChangeKind(StrEnum):
    """What changes when a package is upgraded to its fixed version, told from the versions alone
    (#60).

    - PATCH: only the distribution's revision changes, such as 3.0.2-0ubuntu1.12 to
      3.0.2-0ubuntu1.15. The distribution backported a fix to the same upstream version.
    - UPSTREAM: the upstream version changes within the same major version.
    - MAJOR: the major version changes, or the minor one of a 0.x version. It may not be
      compatible.
    - UNKNOWN: there is no fixed version, or a version could not be read.
    """

    PATCH = "patch"
    UPSTREAM = "upstream"
    MAJOR = "major"
    UNKNOWN = "unknown"
