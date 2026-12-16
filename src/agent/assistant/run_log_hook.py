import json
import logging
from typing import Any

from agent.assistant.hook_model import HookModel
from agent.assistant.post_hook import PostHook
from agent.assistant.task_end import TaskEnd
from agent.results import ServerReport

logger = logging.getLogger("agent.runs")


class RunLogHook(PostHook):
    """Records every task as one JSON line on the `agent.runs` logger (#45).

    The redacted input, the tools asked for, the verdicts with their evidence (snapshot time, check
    version, advisory), the outcome or stop reason and the model usage. LangSmith keeps no bodies
    (SEC-05), so this is how a run is followed. It moves to the run tables of #38 once they exist.
    No addresses, file contents or error messages (SEC-04).
    """

    required = False

    async def after(self, end: TaskEnd, model: HookModel) -> None:
        logger.info(json.dumps(_record(end), ensure_ascii=False))


def _record(end: TaskEnd) -> dict[str, Any]:
    return {
        "task": end.start.task.value,
        "thread_id": end.start.thread_id,
        "model": end.start.model,
        "input": end.start.input,
        "outcome": end.outcome.value,
        "stop_reason": end.stop_reason,
        "failure": end.failure.value if end.failure else "",
        "error": end.error,
        "tools": list(end.tools),
        "verdicts": [_verdicts(report) for report in end.reports],
        "input_tokens": end.input_tokens,
        "output_tokens": end.output_tokens,
    }


def _verdicts(report: ServerReport) -> dict[str, Any]:
    return {
        "server": report.server,
        "collected_at": report.collected_at.isoformat() if report.collected_at else None,
        "findings": [
            {"advisory": f.advisory_id, "package": f.package, "version": f.version}
            for f in report.findings
        ],
        "checks": [
            {"check": r.check, "version": r.version, "status": r.status.value}
            for r in report.check_results
        ],
        "unknowns": len(report.unknowns),
    }
