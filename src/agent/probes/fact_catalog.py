from pathlib import Path

from agent.probes.fact_spec import FactSpec


class FactCatalog:
    """The facts collected from every server, and those the model proposed (CHK-06).

    Only administrators add, accept or reject entries. A name keeps its meaning for good: it is
    never given to another entry, even after removal, so stored snapshots are judged the same way
    later (CHK-06). Which facts the catalog starts with is undecided (CHK-06).
    """

    def __init__(self, path: Path) -> None:
        self.path = path

    def all(self) -> list[FactSpec]:
        """Return the accepted facts, ordered by name. Proposals are not included."""
        raise NotImplementedError

    def get(self, name: str) -> FactSpec:
        """Return an accepted fact. Raises FactError if there is none by that name."""
        raise NotImplementedError

    def add(self, spec: FactSpec) -> None:
        """Add a fact written by an administrator. Raises FactError if it is invalid or taken.

        Invalid means: an unknown probe, TEXT without a reason, CHOICE without choices, a parser or
        a key other than an attribute on a secret file (`FactSpec.secret`), or a name that was ever
        used.
        """
        raise NotImplementedError

    def propose(self, spec: FactSpec) -> None:
        """Keep a fact proposed by the model until an administrator decides on it.

        It is not collected before it is accepted. Raises FactError on the same grounds as `add`,
        or if it asks for root: only `accept` grants that.
        """
        raise NotImplementedError

    def proposals(self) -> list[FactSpec]:
        """Return the facts waiting for a decision, ordered by name."""
        raise NotImplementedError

    def accept(self, name: str, *, root: bool = False) -> None:
        """Move a proposal into the catalog, reading it with the root helper if `root` (SRV-05).

        Raises FactError if there is no such proposal.
        """
        raise NotImplementedError

    def reject(self, name: str) -> None:
        """Drop a proposal. Raises FactError if there is no such proposal."""
        raise NotImplementedError
