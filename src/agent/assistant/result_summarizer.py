from collections import Counter
from collections.abc import Callable, Sequence

from agent.assistant.result_summary import ResultSummary
from agent.assistant.result_summary_prompt import RESULT_SUMMARY_PROMPT
from agent.assistant.task_agent import TaskAgent
from agent.assistant.task_budget import TaskBudget
from agent.assistant.task_result_kind import TaskResultKind
from agent.assistant.task_spec import TaskSpec
from agent.assistant.written_summary import WrittenSummary
from agent.models import ModelTask
from agent.results import Finding, FixStatus, ServerReport

SUMMARY_TASK = TaskSpec(ModelTask.EXPLAIN, RESULT_SUMMARY_PROMPT, ResultSummary)

# The most lines one part of the input lists; the rest is counted, as in the alert.
MOST_LINES = 50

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


class ResultSummarizer:
    """Has the model for automatic tasks summarize new results for the user (WEB-02).

    Once per scheduled scan, within the tokens `tokens` gives: a call that would go over is not
    made, and a summary whose call went over is not kept (WEB-02). The model
    sees no server name or address, installed version or place: only advisory ids, packages,
    fixes, checks and what could not be checked, each with how many servers it is on (SEC-04).
    A missing or failing model leaves the results without a summary and says why; no other
    model is tried (MDL-04). `agent` makes the task agent for a budget.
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
                return WrittenSummary(text, spec=agent.spec)
            return WrittenSummary(note="the model wrote nothing")
        return WrittenSummary(note=NOTES[result.kind])


def summary_input(reports: Sequence[ServerReport]) -> str:
    """The results without anything that names or describes a server, counted by servers."""
    findings: Counter[str] = Counter()
    checks: Counter[str] = Counter()
    unknowns: Counter[str] = Counter()
    for report in reports:
        for finding in {_finding(f) for f in report.findings}:
            findings[finding] += 1
        for check in {f"{r.check} (version {r.version}): {r.status}" for r in report.check_results}:
            checks[check] += 1
        for unknown in {f"{u.subject}: {u.reason.name.lower()}" for u in report.unknowns}:
            unknowns[unknown] += 1
    parts = [f"Servers with new results: {len(reports)}"]
    for heading, counted in (
        ("Vulnerabilities", findings),
        ("Checks", checks),
        ("Could not check", unknowns),
    ):
        if counted:
            lines = [f"- {line} (servers: {count})" for line, count in sorted(counted.items())]
            if len(lines) > MOST_LINES:
                lines = [*lines[:MOST_LINES], f"- and {len(lines) - MOST_LINES} more"]
            parts.append(f"{heading}:\n" + "\n".join(lines))
    return "\n\n".join(parts)


def _finding(finding: Finding) -> str:
    if finding.malicious:
        return f"{finding.advisory_id} {finding.ecosystem}/{finding.package}: malicious package"
    if finding.fix is FixStatus.AVAILABLE and finding.fixed_version:
        fix = f"fixed in {finding.fixed_version}"
    elif finding.fix is FixStatus.UBUNTU_PRO_ONLY:
        fix = "fixed in Ubuntu Pro only"
    elif finding.fix is FixStatus.UPSTREAM and finding.fixed_version:
        fix = f"fixed upstream in {finding.fixed_version}, maybe not in the repository yet"
    elif finding.fix is FixStatus.NO_RANGE:
        fix = "no fix known: NVD gives no version range"
    else:
        fix = "no fix yet"
    return f"{finding.advisory_id} {finding.ecosystem}/{finding.package}: {fix}"
