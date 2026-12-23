"""An impact as plain text, for the command line and the agent's tool (#62)."""

from collections.abc import Iterable

from agent.remediation.each_place import each_place
from agent.remediation.impact import Impact
from agent.remediation.server_impact import ServerImpact
from agent.results import Unknown


def format_impact(impact: Impact) -> str:
    """Every affected server by its registered name, never its address (SEC-04)."""
    kind = "malicious package" if impact.malicious else "vulnerability"
    if impact.severity is not None:
        kind += f", {impact.severity}"
    fixable = "a fixed version is available" if impact.fixable else "no fixed version yet"
    lines = [
        f"{impact.advisory_id} ({kind}): {impact.server_count} server(s), {fixable}",
    ]
    if len(impact.records) > 1 or impact.records[:1] not in ((), (impact.advisory_id,)):
        lines.append(f"Found by: {', '.join(impact.records)}")
    lines += [_server(server) for server in each_place(impact.servers)]
    if impact.not_known:
        lines.append(format_not_known(impact.not_known))
    return "\n".join(lines)


def format_not_known(servers: Iterable[Unknown]) -> str:
    """The servers nothing can be said of, by their registered names, with the reason (CHK-04)."""
    return f"Not known for: {'; '.join(f'{s.subject} ({s.detail})' for s in servers)}"


def _server(found: ServerImpact) -> str:
    fixed = found.fixed_version or "none"
    parts = [
        (
            f"- {found.server}: {found.ecosystem} {found.package} {found.version} -> {fixed}"
            f" (fix: {found.fix})"
        ),
        f"restart: {found.restart}",
    ]
    if found.exposure is not None:
        parts.append(found.exposure.text)
    if found.location:
        parts.append(f"at {found.location}")
    if found.services:
        states = ", ".join(
            f"{s.name} ({'running' if s.running else 'stopped'})" for s in found.services
        )
        parts.append(f"services: {states}")
    if found.reboot_pending is not None:
        parts.append(f"reboot pending: {'yes' if found.reboot_pending else 'no'}")
    if found.collected_at is not None:
        parts.append(f"snapshot: {found.collected_at:%Y-%m-%d %H:%M} UTC")
    if found.suppressed:
        parts.append("suppressed")
    line = "; ".join(parts)
    for unknown in found.unknowns:
        line += f"\n    unknown: {unknown.subject} ({unknown.reason}): {unknown.detail}"
    return line
