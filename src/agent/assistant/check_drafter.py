import asyncio
from collections.abc import Sequence
from typing import Any

from agent.checks import Author, Check, CheckError, CheckExample, CheckStore, advisory_ids
from agent.probes import FactCatalog
from agent.results import Status
from agent.scan import Scanner


class CheckDrafter:
    """Saves a check the model wrote as a draft, once code has tried it on its examples (AGT-04).

    Conversations and the automatic writing (AGT-05) both save through it.
    """

    def __init__(self, facts: FactCatalog, checks: CheckStore, scanner: Scanner) -> None:
        self.facts = facts
        self.checks = checks
        self.scanner = scanner

    async def save(
        self,
        name: str,
        source: str,
        vulnerable: Any,
        safe: Any,
        advisories: Sequence[str],
        *,
        actor: int | None = None,
    ) -> Check:
        """Raises CheckError if the check, an example or an id is not one a draft can have."""
        ids = advisory_ids(advisories)
        catalog = {spec.name: spec for spec in await asyncio.to_thread(self.facts.all)}
        # Each of these runs a program (CHK-03), so not in the thread that answers the web page.
        await asyncio.to_thread(self.scanner.language.validate, source, catalog)
        check = Check(name, source, Author.MODEL, advisories=ids)
        examples = (
            CheckExample.from_model(Status.VULNERABLE, vulnerable, catalog),
            CheckExample.from_model(Status.OK, safe, catalog),
        )
        await asyncio.to_thread(self.scanner.language.verify, check, examples)
        # A mistyped id would never be found, and the check would silently never run (CHK-03).
        if missing := await asyncio.to_thread(self.scanner.not_named, ids):
            raise CheckError(
                f"The vulnerability data does not name {', '.join(missing)}. It holds what concerns"
                " the servers scanned so far"
            )
        return await asyncio.to_thread(self.checks.save, check, examples, actor=actor)
