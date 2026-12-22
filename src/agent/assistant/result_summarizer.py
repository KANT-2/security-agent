from collections import Counter
from collections.abc import Callable, Sequence

from agent.assistant.result_summary import ResultSummary
from agent.assistant.result_summary_prompt import RESULT_SUMMARY_PROMPT
from agent.assistant.safety_claims import SafetyClaims
from agent.assistant.task_agent import TaskAgent
from agent.assistant.task_budget import TaskBudget
from agent.assistant.task_result_kind import TaskResultKind
from agent.assistant.task_spec import TaskSpec
from agent.assistant.written_summary import WrittenSummary
from agent.models import ModelTask
from agent.results import (
    FINDING_UNIT,
    Finding,
    FixStatus,
    ServerReport,
    Status,
    cut_lines,
    exposure_totals,
    finding_rank,
    finding_totals,
    fixable_groups,
    severity_totals,
)

SUMMARY_TASK = TaskSpec(ModelTask.EXPLAIN, RESULT_SUMMARY_PROMPT, ResultSummary)

# The most lines one part of the input lists; the rest is counted, as in the alert.
MOST_LINES = 50

# The order of check results: what needs action first.
CHECK_ORDER = (Status.VULNERABLE, Status.UNKNOWN, Status.OK)

# What a call is guessed to use before it is made: a token for every few characters sent, and
# room for the answer and the model's reasoning.
CHARACTERS_PER_TOKEN = 3
ANSWER_TOKENS = 2_000

# Why a result has no summary. Only the kind of failure is kept, never the provider's words.
NOTES = {
    TaskResultKind.NO_MODEL: "no model is set for automatic tasks (VULN_AGENT_TASK_MODEL)",
    TaskResultKind.REFUSAL: "the model refused",
    TaskResultKind.ERROR: "the model failed",
    TaskResultKind.INVALID: "the model did not answer in the expected form",
    TaskResultKind.STOPPED: "the token limit for summaries was reached",
}


# A summary that calls something safe that the results did not is left out (AGT-02).
SAFETY_CLAIM = "the summary called something safe that the results did not"


class ResultSummarizer:
    """Has the model for automatic tasks summarize new results for the user (WEB-02).

    Once per scheduled scan, within the tokens `tokens` gives: a call that would go over is not
    made, and a summary whose call went over is not kept (WEB-02). The model
    sees no server name or address, installed version or place: only advisory ids, packages,
    fixes, checks and what could not be checked, each with how many servers it is on (SEC-04).
    A missing or failing model leaves the results without a summary and says why; no other
    model is tried (MDL-04). A summary that calls something safe that the results judged
    vulnerable or could not check is left out too (AGT-02). `agent` makes the task agent for a
    budget.
    """

    def __init__(self, agent: Callable[[TaskBudget], TaskAgent], tokens: Callable[[], int]) -> None:
        self._agent = agent
        self._tokens = tokens

    async def summarize(self, reports: Sequence[ServerReport]) -> WrittenSummary:
        try:
            tokens = self._tokens()
            budget = TaskBudget(tokens)
        except ValueError as error:
            # A setting that cannot be used: the results are posted without a summary.
            return WrittenSummary(note=str(error))
        data = summary_input(reports)
        guessed = (len(RESULT_SUMMARY_PROMPT) + len(data)) // CHARACTERS_PER_TOKEN + ANSWER_TOKENS
        if guessed > tokens:
            return WrittenSummary(note=f"the results are too many to summarize in {tokens} tokens")
        agent = self._agent(budget)
        result = await agent.run(SUMMARY_TASK, data)
        if (used := result.input_tokens + result.output_tokens) > tokens:
            return WrittenSummary(note=f"the summary used {used} tokens, more than {tokens}")
        if result.kind is TaskResultKind.ANSWER and isinstance(result.answer, ResultSummary):
            if text := result.answer.summary.strip():
                if SafetyClaims.of(reports).find(text):
                    return WrittenSummary(note=SAFETY_CLAIM)
                return WrittenSummary(text, spec=agent.spec)
            return WrittenSummary(note="the model wrote nothing")
        return WrittenSummary(note=NOTES[result.kind])


def summary_input(reports: Sequence[ServerReport]) -> str:
    """The results without anything that names or describes a server, counted by servers.

    Each part starts with totals counted before any list is cut, so what is left out is still
    counted (finding_totals). Lists put what matters most first, then go by text, so the same
    results always give the same input: malicious packages, then vulnerabilities by how they can
    be fixed; vulnerable checks before unknown and ok ones. Fixable vulnerabilities are also
    grouped by package and fixed version, most first (fixable_groups).
    """
    all_findings = [finding for report in reports for finding in report.findings]
    findings: dict[str, tuple[int, int]] = {}
    checks: dict[str, tuple[int, int]] = {}
    unknowns: dict[str, tuple[int, int]] = {}
    for report in reports:
        _count(findings, {(_finding(f), finding_rank(f)) for f in report.findings})
        _count(
            checks,
            {
                (f"{r.check} (version {r.version}): {r.status}", CHECK_ORDER.index(r.status))
                for r in report.check_results
            },
        )
        _count(unknowns, {(f"{u.subject}: {u.reason.name.lower()}", 0) for u in report.unknowns})
    parts = [f"Servers with new results: {len(reports)}"]
    if findings:
        totals = "\n".join(f"- {kind}: {count}" for kind, count in finding_totals(all_findings))
        parts.append(
            f"Vulnerabilities: {len(all_findings)} findings, {FINDING_UNIT}, so one on two"
            f" servers counts twice. All are counted, also those the lists below leave out:\n"
            + totals
        )
        if rated := severity_totals(all_findings):
            told = ", ".join(f"{name}: {count}" for name, count in rated)
            parts.append(f"Severity, as the vulnerability data rates them: {told}")
        if used := exposure_totals(all_findings):
            told = ", ".join(f"{name}: {count}" for name, count in used)
            parts.append(
                "Whether the kernel module or service a vulnerability is in runs on the server;"
                f" one that does not can still be started, so it is not safe: {told}"
            )
        if groups := fixable_groups(all_findings):
            parts.append(
                "Fix available, by package and fixed version, most first:\n"
                + _bulleted(cut_lines(groups, MOST_LINES, "groups"))
            )
        parts.append("Vulnerabilities, most urgent first:\n" + _listed(findings))
    if checks:
        by_rank = Counter({rank: 0 for rank in range(len(CHECK_ORDER))})
        for rank, servers in checks.values():
            by_rank[rank] += servers
        counted = ", ".join(f"{s}: {by_rank[r]}" for r, s in enumerate(CHECK_ORDER))
        parts.append(
            f"Checks: {by_rank.total()} results, one for each check on each server"
            f" ({counted}), vulnerable first:\n" + _listed(checks)
        )
    if unknowns:
        total = sum(servers for _, servers in unknowns.values())
        parts.append(
            f"Could not check: {total}, one for each thing on each server:\n" + _listed(unknowns)
        )
    return "\n\n".join(parts)


def _count(counted: dict[str, tuple[int, int]], lines: set[tuple[str, int]]) -> None:
    """Add one server to each line's (rank, servers)."""
    for line, rank in lines:
        counted[line] = (rank, counted.get(line, (rank, 0))[1] + 1)


def _listed(counted: dict[str, tuple[int, int]]) -> str:
    ordered = sorted(counted.items(), key=lambda item: (item[1][0], item[0]))
    lines = [f"{line} (servers: {servers})" for line, (_, servers) in ordered]
    return _bulleted(cut_lines(lines, MOST_LINES))


def _bulleted(lines: list[str]) -> str:
    return "\n".join(f"- {line}" for line in lines)


def _finding(finding: Finding) -> str:
    if finding.malicious:
        return f"{finding.advisory_id} {finding.ecosystem}/{finding.package}: malicious package"
    if finding.fix is FixStatus.AVAILABLE:
        fix = f"fixed in {finding.fixed_version}" if finding.fixed_version else "fix available"
    elif finding.fix is FixStatus.UBUNTU_PRO_ONLY:
        fix = "fixed in Ubuntu Pro only"
    elif finding.fix is FixStatus.UPSTREAM:
        version = f" in {finding.fixed_version}" if finding.fixed_version else ""
        fix = f"fixed upstream{version}, maybe not in the repository yet"
    elif finding.fix is FixStatus.NO_RANGE:
        fix = "no fix known: NVD gives no version range"
    else:
        fix = "no fix yet"
    severity = f" ({finding.severity_text})" if finding.severity else ""
    return f"{finding.advisory_id}{severity} {finding.ecosystem}/{finding.package}: {fix}"
