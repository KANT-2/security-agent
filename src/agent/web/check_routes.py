from fastapi import APIRouter

from agent.application import Application
from agent.checks import Check
from agent.web.activation_scope import ActivationScope
from agent.web.check_detail import CheckDetail
from agent.web.check_summary import CheckSummary
from agent.web.example_summary import ExampleSummary


def check_router(application: Application) -> APIRouter:
    """Checks and their activation (SRV-04).

    These are the administrator's decisions. No tool of the model reaches them, and resuming a
    conversation does not stand for them.
    """
    router = APIRouter(prefix="/api/checks", tags=["checks"])
    checks = application.checks

    def summary(check: Check) -> CheckSummary:
        activation = str(checks.activation(check.name, check.version))
        return CheckSummary(
            name=check.name, version=check.version, author=check.author, activation=activation
        )

    @router.get("")
    def list_checks() -> list[CheckSummary]:
        return [summary(check) for check in checks.all()]

    @router.get("/{name}/{version}")
    def show_check(name: str, version: int) -> CheckDetail:
        """The source, the previous version to compare with, and the examples (SRV-04)."""
        check = checks.get(name, version)
        previous = checks.get(name, version - 1).source if version > 1 else None
        octal = {spec.name for spec in application.facts.all() if spec.octal}
        examples = [
            ExampleSummary(
                expected=example.expected,
                facts=dict(example.snapshot.facts),
                octal=sorted(octal & set(example.snapshot.facts)),
                packages=[
                    f"{p.ecosystem}/{p.name} {p.version}"
                    for p in example.snapshot.inventory.packages
                ],
            )
            for example in checks.examples(name, version)
        ]
        return CheckDetail(
            **summary(check).model_dump(),
            source=check.source,
            previous_source=previous,
            examples=examples,
        )

    @router.post("/{name}/{version}/activate")
    def activate_check(name: str, version: int, scope: ActivationScope) -> CheckSummary:
        # Only a registered server can be named (SEC-02).
        server = application.servers.get(scope.server).name if scope.server else None
        checks.activate(name, version, server)
        return summary(checks.get(name, version))

    @router.post("/{name}/{version}/dismiss")
    def dismiss_check(name: str, version: int) -> CheckSummary:
        checks.dismiss(name, version)
        return summary(checks.get(name, version))

    @router.post("/{name}/{version}/deactivate")
    def deactivate_check(name: str, version: int, scope: ActivationScope) -> CheckSummary:
        server = application.servers.get(scope.server).name if scope.server else None
        checks.deactivate(name, version, server)
        return summary(checks.get(name, version))

    return router
