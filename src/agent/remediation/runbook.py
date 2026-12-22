from dataclasses import dataclass, replace

from agent.remediation.change_kind import ChangeKind
from agent.remediation.runbook_step import RunbookStep
from agent.remediation.simulation import Simulation
from agent.remediation.simulation_outcome import SimulationOutcome

_CHANGES = {
    ChangeKind.PATCH: "only the distribution's revision changes: a backported fix",
    ChangeKind.UPSTREAM: "the upstream version changes within its major version",
    ChangeKind.MAJOR: "the major version changes: check that what uses it still works",
    ChangeKind.UNKNOWN: "unknown",
}


@dataclass(frozen=True)
class Runbook:
    """What an administrator does to fix one vulnerability on one server (#61).

    It is guidance: the agent never runs it (AGT-02, SEC-01). Every command and step is made by
    code. `explanation` is what a model wrote about it, kept apart and never changing a command
    (AGT-03); `explanation_note` says why there is none. A `malicious` package is removed rather
    than upgraded, and `response` says how to handle a server that may be compromised.
    """

    advisory_id: str
    server: str
    steps: tuple[RunbookStep, ...]
    restart: tuple[str, ...] = ()
    restart_notes: tuple[str, ...] = ()
    check: str = ""
    malicious: bool = False
    response: tuple[str, ...] = ()
    explanation: str = ""
    explanation_note: str = ""

    def explained(self, explanation: str = "", note: str = "") -> "Runbook":
        """The same runbook with a model's explanation, or a note on why there is none."""
        return replace(self, explanation=explanation, explanation_note=note)

    def markdown(self) -> str:
        """The runbook as Markdown. A model's text is quoted under its own heading."""
        lines = [
            f"# {self.advisory_id} on {self.server}",
            "",
            "The agent runs none of this. Review each command, then run it yourself.",
        ]
        if self.malicious:
            lines += [
                "",
                (
                    "This is a malicious package, not a bug to wait for a fix of: remove it, and treat"
                    " the server as compromised."
                ),
            ]
        for step in self.steps:
            lines += ["", *(_removal(step) if self.malicious else _step(step))]
        if self.response:
            lines += ["", "## Respond", ""]
            lines += [f"- {note}" for note in self.response]
        if self.restart or self.restart_notes:
            lines += ["", "## Restart", ""]
            lines += [f"- {note}" for note in self.restart_notes]
            lines += _commands(self.restart)
        if self.check:
            lines += ["", "## Check", "", self.check]
        lines += ["", "## Explanation written by a model", ""]
        if self.explanation:
            lines += ["> " + line if line else ">" for line in self.explanation.splitlines()]
        else:
            lines.append(f"None: {self.explanation_note or 'not asked for'}.")
        return "\n".join(lines) + "\n"


def _step(step: RunbookStep) -> list[str]:
    fixed = step.fixed_version or "no fixed version"
    lines = [
        f"## {step.package} {step.installed_version} → {fixed} ({step.ecosystem})",
        "",
        f"- Change: {_CHANGES[step.test.change]}",
        f"- Upgrade test: {_simulation(step)}",
    ]
    simulation = step.test.simulation
    for label, names in (
        ("Would also remove", simulation.removed),
        ("Would also upgrade", simulation.upgraded),
        ("Would also install", simulation.installed),
    ):
        if names:
            lines.append(f"- {label}: {', '.join(names)}")
    if step.test.together is not None:
        lines.append(f"- With this server's other packages: {_together(step.test.together)}")
    lines += [f"- {note}" for note in step.notes]
    for title, commands in (
        ("Upgrade", step.upgrade),
        ("Verify", step.verify),
        ("Roll back", step.rollback),
    ):
        if commands:
            lines += ["", f"### {title}", "", *_commands(commands)]
    return lines


def _removal(step: RunbookStep) -> list[str]:
    lines = [f"## {step.package} {step.installed_version} ({step.ecosystem}): malicious", ""]
    lines += [f"- {note}" for note in step.notes]
    for title, commands in (("Remove", step.remove), ("Verify", step.verify)):
        if commands:
            lines += ["", f"### {title}", "", *_commands(commands)]
    return lines


def _simulation(step: RunbookStep) -> str:
    simulation = step.test.simulation
    if simulation.outcome is SimulationOutcome.UNKNOWN:
        return f"unknown: {_plain(simulation.reason)}"
    where = f" in {simulation.image}" if simulation.image else ""
    reason = f": {_plain(simulation.reason)}" if simulation.reason else ""
    return f"{simulation.outcome}{where}{reason}"


def _together(simulation: Simulation) -> str:
    if simulation.outcome is SimulationOutcome.UNKNOWN:
        return f"unknown: {_plain(simulation.reason)}"
    told = "can be installed together" if not simulation.reason else _plain(simulation.reason)
    parts = [f"{simulation.outcome}: {told}"]
    if simulation.removed:
        parts.append(f"would remove {', '.join(simulation.removed)}")
    if simulation.left_out:
        parts.append(f"{len(simulation.left_out)} not in the test's repositories, so not known")
    return "; ".join(parts)


def _commands(commands: tuple[str, ...]) -> list[str]:
    return ["```sh", *commands, "```"] if commands else []


def _plain(text: str) -> str:
    """Text from a package manager, on one line and unable to open code in Markdown."""
    return " ".join(text.replace("`", "'").split())
