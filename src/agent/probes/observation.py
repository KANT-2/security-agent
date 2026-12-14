from collections.abc import Mapping
from dataclasses import dataclass, field

Value = str | int | bool | None


@dataclass(frozen=True)
class Observation:
    """What a probe saw.

    `private_values` holds file and response bodies. Use them only to reach a verdict; they must
    never appear in reports or reach the model (SEC-04).
    """

    values: Mapping[str, Value]
    private_values: Mapping[str, Value] = field(default_factory=dict, repr=False)
