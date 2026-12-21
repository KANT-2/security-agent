from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Cpe:
    """The fields of a CPE 2.3 name that NVD data is matched by (#108).

    `part` is `a` for an application, `o` for an operating system and `h` for hardware. Vendor,
    product and version are kept as the name spells them, escapes included: the reviewed table
    that maps packages to CPEs names them the same way. `*` means any value.
    """

    part: str
    vendor: str
    product: str
    version: str

    @classmethod
    def parse(cls, name: str) -> "Cpe | None":
        """The CPE of a formatted string such as `cpe:2.3:a:nginx:nginx:1.26.2:*:...`, or None."""
        fields = _fields(name)
        if len(fields) < 6 or fields[:2] != ["cpe", "2.3"] or fields[2] not in ("a", "o", "h"):
            return None
        return cls(fields[2], fields[3], fields[4], fields[5])


def _fields(name: str) -> list[str]:
    """Split at each colon that a backslash does not escape, as in `cpe:2.3:a:a\\:b:...`."""
    fields, field, escaped = [], [], False
    for char in name:
        if escaped:
            field.append(char)
            escaped = False
        elif char == "\\":
            field.append(char)
            escaped = True
        elif char == ":":
            fields.append("".join(field))
            field = []
        else:
            field.append(char)
    fields.append("".join(field))
    return fields
