from collections.abc import Sequence
from typing import Any

from langchain.tools import tool
from langchain_core.tools import BaseTool

from agent.assistant.check_draft import CURRENT_DRAFT, CheckDraft
from agent.assistant.check_drafter import CheckDrafter
from agent.assistant.tools import answered, describe_fact, fact_type, failing
from agent.checks import CheckError, CheckStore
from agent.probes import FactCatalog, FactError, FactSpec
from agent.scan import Scanner

# How often a check may be tried on its examples in one run, and how many facts may be proposed
# for it (AGT-05). One reply can hold any number of calls.
MOST_TRIES = 5
MOST_PROPOSED = 3


def writing_tools(facts: FactCatalog, checks: CheckStore, scanner: Scanner) -> list[BaseTool]:
    """The tools for writing a check automatically (AGT-05): list_facts, write_check, propose_fact.

    They work on the draft of the run going on (CURRENT_DRAFT). Code gives the check its name and
    allows no vulnerability but the one asked about, so text in a record cannot have another check
    changed or a check tied to something else (SEC-06). One run saves one check at most.
    """
    drafter = CheckDrafter(facts, checks, scanner)

    def current() -> CheckDraft:
        if (draft := CURRENT_DRAFT.get()) is None:
            raise RuntimeError("No check is being written")
        return draft

    @tool
    async def list_facts() -> list[dict[str, Any]]:
        """List the facts that checks may use, with the shape of their values. No values."""
        return [describe_fact(spec) for spec in facts.all()]

    @tool
    async def write_check(
        source: str,
        vulnerable_example: dict[str, Any],
        safe_example: dict[str, Any],
        advisories: list[str],
    ) -> str:
        """Save the check, written in the check language, as a draft.

        Each example is a made-up snapshot: {"facts": {name: value}}. The check must find the
        vulnerable example and pass the safe one. advisories are the ids from the input that the
        condition is about. The check gets its name from the vulnerability.
        """
        return await answered(
            _write(current(), source, vulnerable_example, safe_example, advisories)
        )

    @tool
    async def propose_fact(
        name: str,
        probe: str,
        subject: str,
        value_type: str,
        key: str,
        reason: str,
        choices: list[str] | None = None,
    ) -> str:
        """Propose a fact to collect from every server, for an administrator to accept or reject.

        name is lowercase words joined by dots, such as cups_browsed.running. These can be read,
        and nothing else, so not what is inside a file:
        - probe file, subject its absolute path: key exists (value_type boolean), mode (number),
          owner or group (text), type (choice of file, directory, socket)
        - probe service, subject its name: key exists or running (boolean)
        - probe tcp, subject a port number: key open (boolean), product (text), version (version)
        - probe sshd, subject empty: key a setting as sshd -T names it, such as maxauthtries
          (boolean, number or text)
        - probe kernel, subject a setting as sysctl names it: key setting (number)
        """
        return await answered(
            _propose(current(), name, probe, subject, value_type, key, choices, reason)
        )

    async def _write(
        draft: CheckDraft, source: str, vulnerable: Any, safe: Any, advisories: Sequence[str]
    ) -> str:
        async with draft.lock:
            if draft.saved is not None:
                raise CheckError("The check of this vulnerability is saved already")
            if draft.tries >= MOST_TRIES:
                raise CheckError(f"It was tried {MOST_TRIES} times: answer without a check")
            draft.tries += 1
            request = draft.request
            if not advisories or not set(advisories) <= set(request.ids):
                raise CheckError("advisories are one or more of the ids in the input")
            saved = await drafter.save(request.check_name, source, vulnerable, safe, advisories)
            draft.saved = saved
        return f"Saved as a draft. {len(saved.advisories)} vulnerability ids are attached."

    async def _propose(
        draft: CheckDraft,
        name: str,
        probe: str,
        subject: str,
        value_type: str,
        key: str,
        choices: list[str] | None,
        reason: str,
    ) -> str:
        async with draft.lock:
            if name in {spec.name for spec in facts.proposals()}:
                # Another vulnerability needed it too: this one waits for it as well.
                draft.needs.append(name)
                return f"{name} is proposed already. An administrator will decide on it."
            if len(set(draft.needs)) >= MOST_PROPOSED:
                raise FactError(f"At most {MOST_PROPOSED} facts can be proposed for one check")
            facts.propose(
                FactSpec(
                    name,
                    probe,
                    subject,
                    fact_type(value_type),
                    key,
                    choices=tuple(choices or ()),
                    reason=reason,
                )
            )
            draft.needs.append(name)
        return f"Proposed {name}. An administrator will decide on it."

    return failing([list_facts, write_check, propose_fact])
