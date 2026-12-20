import json
import os
import tempfile
from datetime import datetime
from pathlib import Path

from agent.advisories.advisory_error import AdvisoryError


class KevStore:
    """The KEV list kept on disk, with when it was downloaded (AGT-05).

    It is public data that can be downloaded again, so it stays beside the vulnerability data,
    not in the database. A new list replaces the old one in one rename, so an interrupted write
    leaves the earlier list.
    """

    def __init__(self, path: Path) -> None:
        self.path = path

    def save(self, ids: frozenset[str], updated_at: datetime) -> None:
        data = json.dumps({"updated_at": updated_at.isoformat(), "ids": sorted(ids)})
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            handle, temporary = tempfile.mkstemp(dir=self.path.parent, prefix=".kev-")
            try:
                with os.fdopen(handle, "w", encoding="utf-8") as file:
                    file.write(data)
                os.replace(temporary, self.path)
            except BaseException:
                Path(temporary).unlink(missing_ok=True)
                raise
        except OSError as error:
            raise AdvisoryError(
                f"The KEV list could not be saved ({error.strerror or type(error).__name__})"
            ) from None

    def load(self) -> tuple[frozenset[str], datetime] | None:
        """The kept list and when it was downloaded, or None if there is none to read."""
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return frozenset(data["ids"]), datetime.fromisoformat(data["updated_at"])
        except (OSError, ValueError, KeyError, TypeError):
            return None
