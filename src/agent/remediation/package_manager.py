from dataclasses import dataclass


@dataclass(frozen=True)
class PackageManager:
    """The command templates of one package manager, for runbooks (#61).

    The commands are shown to an administrator, who runs them: the agent never does (AGT-02,
    SEC-01). Templates take {package}, {version} (the fixed one) and {previous} (the installed
    one), each checked with is_safe_package before it is put in.

    - `upgrade`, `verify`, `rollback`: commands, in order.
    - `remove`: commands that remove a malicious package and what was built from it.
    - `notes`: what the administrator should know about these commands.
    - `restart_check`: a command that lists services still using an old library, if there is one.
    - `unasked`: how a command begins, and what it begins with to ask nothing: an approved command
      runs without input (REM-01).
    - `in_project`: whether its commands belong in the application's folder or environment.
    """

    name: str
    upgrade: tuple[str, ...]
    verify: tuple[str, ...]
    rollback: tuple[str, ...]
    remove: tuple[str, ...]
    notes: tuple[str, ...] = ()
    restart_check: str = ""
    unasked: tuple[tuple[str, str], ...] = ()
    in_project: bool = False

    def commands(
        self, templates: tuple[str, ...], package: str, version: str, previous: str
    ) -> tuple[str, ...]:
        return tuple(
            t.format(package=package, version=version, previous=previous) for t in templates
        )
