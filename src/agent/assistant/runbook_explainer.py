import json
import logging
from datetime import UTC, datetime
from html import escape
from time import monotonic
from typing import Any

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

from agent.assistant.model_call_log import ModelCallLog
from agent.assistant.model_call_outcome import ModelCallOutcome
from agent.assistant.model_call_record import ModelCallRecord
from agent.assistant.refusal import refusal_reason
from agent.assistant.runbook_prompt import RUNBOOK_PROMPT
from agent.assistant.safety_claims import SafetyClaims
from agent.assistant.visible_text import visible_text
from agent.models import ModelTask, create_task_model
from agent.remediation import Runbook

logger = logging.getLogger(__name__)

NO_MODEL = "no model is set for explanations (VULN_AGENT_TASK_MODEL)"
SAFETY_CLAIM = "the explanation called something safe that the runbook is about"


class RunbookExplainer:
    """Adds a model's explanation to a runbook, apart from its commands (#61).

    The model gets the vulnerability's id and summary, and for each package its name, versions,
    fix status and upgrade test. Never the server's name or address, its facts or file contents
    (SEC-04). Its answer is kept as text beside the runbook and changes no command or verdict
    (AGT-03). Without a model, or when it refuses or fails, the runbook comes without an
    explanation and a note says why; no other model is tried (MDL-04). So does an explanation that
    calls the vulnerability's packages or the server safe now (AGT-02).
    """

    def __init__(self, spec: str | None, calls: ModelCallLog | None = None) -> None:
        self.spec = spec
        self.calls = calls

    async def explain(self, runbook: Runbook, summary: str = "") -> Runbook:
        if not self.spec:
            return runbook.explained(note=NO_MODEL)
        messages = [
            SystemMessage(RUNBOOK_PROMPT),
            HumanMessage(
                f"<data>\n{escape(visible_text(_data(runbook, summary)), quote=False)}\n</data>"
            ),
        ]
        at, started = datetime.now(UTC), monotonic()
        reply: AIMessage | None = None
        try:
            reply = await create_task_model(self.spec, ModelTask.EXPLAIN).ainvoke(messages)
        except Exception as error:  # noqa: BLE001 - the runbook is given without it.
            self._keep(at, started, ModelCallOutcome.ERROR)
            return runbook.explained(note=f"the model failed ({type(error).__name__})")
        if (refused := refusal_reason(reply)) is not None:
            self._keep(at, started, ModelCallOutcome.REFUSAL, reply)
            return runbook.explained(note=f"the model refused: {refused}")
        self._keep(at, started, ModelCallOutcome.ANSWER, reply)
        if not (text := reply.text.strip()):
            return runbook.explained(note="the model wrote nothing")
        # A runbook is about a vulnerability that is there now (AGT-02).
        items = [runbook.advisory_id, *(step.package for step in runbook.steps)]
        if SafetyClaims.vulnerable(items).find(text):
            return runbook.explained(note=SAFETY_CLAIM)
        return runbook.explained(text)

    def _keep(
        self,
        at: datetime,
        started: float,
        outcome: ModelCallOutcome,
        reply: AIMessage | None = None,
    ) -> None:
        """Keep the call's usage, without its body (#69). A failure to keep it is only logged."""
        if self.calls is None or not self.spec:
            return
        provider, _, model = self.spec.partition(":")
        usage = (reply.usage_metadata if reply is not None else None) or {}
        try:
            self.calls.add(
                ModelCallRecord(
                    at,
                    ModelTask.EXPLAIN,
                    provider,
                    model,
                    usage.get("input_tokens", 0),
                    usage.get("output_tokens", 0),
                    round((monotonic() - started) * 1000),
                    outcome,
                    ModelTask.EXPLAIN.effort,
                )
            )
        except Exception as error:  # noqa: BLE001 - a usage record must not hide the runbook.
            logger.warning("Could not keep an explanation call (%s)", type(error).__name__)


def _data(runbook: Runbook, summary: str) -> str:
    """What the model may know: no server name, address, location, service or command."""
    data: dict[str, Any] = {
        "vulnerability": runbook.advisory_id,
        "malicious_package": runbook.malicious,
        "summary": summary,
        "packages": [
            {
                "package": step.package,
                "ecosystem": step.ecosystem,
                "installed_version": step.installed_version,
                "fixed_version": step.fixed_version,
                "fix": str(step.fix),
                "change": str(step.test.change),
                "upgrade_test": str(step.test.simulation.outcome),
                "would_remove": list(step.test.simulation.removed),
                "would_upgrade": list(step.test.simulation.upgraded),
            }
            for step in runbook.steps
        ],
        "reboot": "sudo reboot" in runbook.restart,
        "restarts_services": any("systemctl restart" in c for c in runbook.restart),
    }
    return json.dumps(data, ensure_ascii=False, indent=2)
