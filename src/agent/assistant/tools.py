from collections.abc import Awaitable

from langchain.tools import tool
from langchain_core.tools import BaseTool
from langgraph.types import interrupt

from agent.checks import Author, Check, CheckError, CheckStore
from agent.results import CheckResult, ServerReport, format_report
from agent.scan import ApprovalRequiredError, Scanner
from agent.servers import ServerError, ServerStore


def build_tools(servers: ServerStore, checks: CheckStore, scanner: Scanner) -> list[BaseTool]:
    """Build the tools of the assistant.

    None of them registers servers, reads keys, approves, grants root access or changes a server
    (SRV-01, SRV-04, SEC-01, SEC-06).
    """

    @tool
    async def list_servers() -> list[str]:
        """List the names of the registered servers."""
        return [server.name for server in servers.all()]

    @tool
    async def scan_server(server: str) -> str:
        """Match the installed packages of a registered server against known vulnerabilities."""
        return await _answer(_scan(server))

    @tool
    async def write_check(name: str, source: str) -> str:
        """Save a check written in the check language. This does not run it."""
        return await _answer(_write(name, source))

    @tool
    async def run_check(name: str, server: str) -> str:
        """Run a saved check on a registered server."""
        return await _answer(_run(name, server))

    @tool
    async def schedule_check(name: str, server: str) -> str:
        """Run a saved check on a registered server in every scheduled scan."""
        return await _answer(_schedule(name, server))

    async def _scan(server: str) -> str:
        [report] = await scanner.scan([server])
        return format_report(report)

    async def _write(name: str, source: str) -> str:
        scanner.language.validate(source)
        checks.save(Check(name, source, Author.MODEL))
        return f"Saved {name}"

    async def _run(name: str, server: str) -> str:
        check = checks.get(name)
        try:
            result = await scanner.run_check(check, server)
        except ApprovalRequiredError:
            # Pause for the administrator. The answer is ignored: the scanner checks again (SEC-06).
            interrupt({"check": check.name, "source": check.source, "server": server})
            result = await scanner.run_check(check, server)
        return _format(result)

    async def _schedule(name: str, server: str) -> str:
        checks.schedule(checks.get(name).name, servers.get(server).name)
        return f"Scheduled {name} on {server}"

    return [list_servers, scan_server, write_check, run_check, schedule_check]


def _format(result: CheckResult) -> str:
    return format_report(ServerReport(result.server, check_results=(result,)))


async def _answer(work: Awaitable[str]) -> str:
    """Tell the model about rejected requests instead of ending the turn."""
    try:
        return await work
    except (ServerError, CheckError, ApprovalRequiredError) as error:
        return f"Rejected: {error}"
