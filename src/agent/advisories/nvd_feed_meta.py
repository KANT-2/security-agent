from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class NvdFeedMeta:
    """The .meta file beside an NVD feed: the size and SHA-256 of the feed's uncompressed JSON."""

    sha256: str
    size: int
    last_modified: str = ""

    @classmethod
    def parse(cls, text: str) -> "NvdFeedMeta":
        """Raises ValueError if a field is missing or cannot be read."""
        fields = dict(line.strip().partition(":")[::2] for line in text.splitlines() if line)
        sha256 = fields["sha256"].strip().upper()
        if len(sha256) != 64 or any(c not in "0123456789ABCDEF" for c in sha256):
            raise ValueError("Not a SHA-256")
        return cls(sha256, int(fields["size"]), fields.get("lastModifiedDate", "").strip())
