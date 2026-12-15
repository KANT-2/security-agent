from collections.abc import Sequence
from pathlib import Path

from agent.checks.activation import Activation
from agent.checks.check import Check
from agent.checks.check_example import CheckExample


class CheckStore:
    """Every version of every check, and where the model's versions are active (SRV-04, AGT-04).

    Versions are never changed. Only administrators activate, dismiss or deactivate them. On each
    server the newest active version of a check is the one used: activating a newer version
    replaces an older one where it applies, and the older one stays in use elsewhere.
    """

    def __init__(self, path: Path) -> None:
        self.path = path

    def save(self, check: Check, examples: Sequence[CheckExample] = ()) -> Check:
        """Save a new version with the examples it was verified on, and return it with its number.

        Earlier versions stay as they are. The caller verifies the check first (AGT-04); the
        examples are kept for the administrator to see before activating (SRV-04). A version by
        the model starts as a draft, and one by an administrator is active on all servers. Raises
        CheckError if the name belongs to a check by another author, or a version by the model
        has no examples.
        """
        raise NotImplementedError

    def get(self, name: str, version: int | None = None) -> Check:
        """Return a version, or the latest one. Raises CheckError if there is none."""
        raise NotImplementedError

    def examples(self, name: str, version: int) -> list[CheckExample]:
        """Return the examples a version was verified on. Raises CheckError if there is none."""
        raise NotImplementedError

    def all(self) -> list[Check]:
        """Return every version of every check, ordered by name and version."""
        raise NotImplementedError

    def activation(self, name: str, version: int) -> Activation:
        """Raises CheckError if there is no such version."""
        raise NotImplementedError

    def activate(self, name: str, version: int, server: str | None = None) -> None:
        """Apply a version written by the model to one server, or to all servers if None.

        Activating more servers adds to those it already applies to. Whether "all servers"
        includes servers registered later is undecided (SRV-04). Raises CheckError if there is no
        such version or an administrator wrote it.
        """
        raise NotImplementedError

    def dismiss(self, name: str, version: int) -> None:
        """Leave a version inactive everywhere, whatever its state, without removing it.

        Raises CheckError as `activate` does.
        """
        raise NotImplementedError

    def deactivate(self, name: str, version: int, server: str | None = None) -> None:
        """Stop applying a version on one server, or everywhere (back to a draft) if None.

        Raises CheckError as `activate` does, or if a server is named while the version is active
        on all servers: deactivate it everywhere and activate it per server instead.
        """
        raise NotImplementedError

    def active_for(self, server: str) -> list[Check]:
        """Return the checks that take part in scheduled verdicts on a server.

        That is, for each check, the newest version that is active on the server. Drafts and
        dismissed versions never appear.
        """
        raise NotImplementedError

    def forget_server(self, server: str) -> None:
        """Remove activations limited to a server that was unregistered."""
        raise NotImplementedError
