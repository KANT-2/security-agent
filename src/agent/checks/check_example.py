from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Self

from agent.checks.check_error import CheckError
from agent.packages import Inventory, Package
from agent.probes import FactSpec, Value
from agent.results import Status
from agent.snapshots import Snapshot

EXAMPLE_SERVER = "example"


@dataclass(frozen=True)
class CheckExample:
    """A made-up snapshot and the verdict a check must reach on it (AGT-04).

    Examples are never taken from a real server (SEC-04).
    """

    expected: Status
    snapshot: Snapshot

    @classmethod
    def from_model(cls, expected: Status, data: Any, facts: Mapping[str, FactSpec]) -> Self:
        """Build an example from what the model wrote. Raises CheckError if it has another shape.

        The shape is {"facts": {name: value}, "packages": [{"ecosystem", "name", "version"}]}.
        Each fact must be in `facts`, the catalog, with a value of the shape its entry promises,
        so a check cannot pass its examples by comparing with values real snapshots never hold.
        """
        if not isinstance(data, Mapping) or not set(data) <= {"facts", "packages"}:
            raise CheckError('An example has only facts and packages: {"facts": {name: value}}')
        given = data.get("facts", {})
        if not isinstance(given, Mapping) or not all(isinstance(name, str) for name in given):
            raise CheckError("Example facts must map fact names to values")
        values = {name: _value(name, value, facts) for name, value in given.items()}
        packages = tuple(_package(item) for item in _list(data.get("packages", [])))
        snapshot = Snapshot(
            EXAMPLE_SERVER, datetime.now(UTC), inventory=Inventory(packages), facts=values
        )
        return cls(expected, snapshot)


def _value(name: str, value: Any, facts: Mapping[str, FactSpec]) -> Value:
    spec = facts.get(name)
    if spec is None:
        raise CheckError(f"Example fact {name!r} is not in the catalog")
    if isinstance(value, list):
        value = tuple(value)
    if not spec.accepts(value):
        shape = f"a list of {spec.type} values" if spec.many else f"a {spec.type} value"
        choices = f" from {', '.join(spec.choices)}" if spec.choices else ""
        raise CheckError(f"Example fact {name!r} must be {shape}{choices}")
    return value


def _list(value: Any) -> list[Any]:
    if not isinstance(value, list):
        raise CheckError("Example packages must be a list")
    return value


def _package(item: Any) -> Package:
    fields = ("ecosystem", "name", "version")
    if not isinstance(item, Mapping) or not all(isinstance(item.get(f), str) for f in fields):
        raise CheckError("Each example package needs an ecosystem, a name and a version")
    return Package(item["ecosystem"], item["name"], item["version"])
