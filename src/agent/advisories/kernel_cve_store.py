import json
import os
import tempfile
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path

from agent.advisories.advisory_error import AdvisoryError


class KernelCveStore:
    """Which source files each CVE of the kernel is in, on disk beside the vulnerability data (#99).

    Public data that can be downloaded again. A new file replaces the old one in one rename, so an
    interrupted write leaves the earlier one.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        # What was read, with the time of the file it was read from.
        self._kept: tuple[int, dict[str, tuple[str, ...]], datetime] | None = None

    def save(self, files: Mapping[str, tuple[str, ...]], updated_at: datetime) -> None:
        data = json.dumps({"updated_at": updated_at.isoformat(), "files": files})
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            handle, temporary = tempfile.mkstemp(dir=self.path.parent, prefix=".kernel-")
            try:
                with os.fdopen(handle, "w", encoding="utf-8") as file:
                    file.write(data)
                os.replace(temporary, self.path)
            except BaseException:
                Path(temporary).unlink(missing_ok=True)
                raise
        except OSError as error:
            raise AdvisoryError(
                f"The kernel's CVE records could not be saved ({type(error).__name__})"
            ) from None

    def updated_at(self) -> datetime | None:
        """When they were downloaded, or None if there are none to read."""
        kept = self._read()
        return kept[1] if kept else None

    def files(self, cve: str) -> tuple[str, ...]:
        """The source files a CVE is in, or none if that is not known."""
        kept = self._read()
        return kept[0].get(cve, ()) if kept else ()

    def _read(self) -> tuple[dict[str, tuple[str, ...]], datetime] | None:
        """Read again only when the file is another one: a scan asks for thousands of CVEs."""
        try:
            changed = self.path.stat().st_mtime_ns
            if self._kept is None or self._kept[0] != changed:
                data = json.loads(self.path.read_text(encoding="utf-8"))
                files = {cve: tuple(names) for cve, names in data["files"].items()}
                self._kept = (changed, files, datetime.fromisoformat(data["updated_at"]))
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return None
        return self._kept[1], self._kept[2]
