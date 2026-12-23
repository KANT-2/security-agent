"""The vuln-agent command. Works without a model or a web page (CHK-05)."""

import argparse
import asyncio
import contextlib
import difflib
import sys
from datetime import UTC
from pathlib import Path

import uvicorn
from dotenv import find_dotenv, load_dotenv

from agent.access import HostKey, render_sudo_rules
from agent.advisories import AdvisoryError
from agent.application import Application
from agent.assistant import ModelCallLog, RunbookExplainer, configure_tracing
from agent.checks import Check, CheckError, CheckTrial, UnusualCharacter
from agent.notify import CHANNELS, NotificationError
from agent.probes import FactError, FactSpec
from agent.remediation import RemediationError, format_impact
from agent.results import UnknownError, format_report
from agent.servers import Server, ServerError, check_key_file
from agent.settings import (
    check_limit,
    classify_hours,
    classify_limit,
    classify_tokens,
    data_dir,
    database_app_role,
    database_owner_url,
    database_url,
    first_missing,
    new_since,
    production,
    scan_channels,
    scan_hours,
    summary_tokens,
    task_model,
)
from agent.storage import MONTHS_KEPT, Database, DatabaseError, archive_partitions, upgrade
from agent.users import UserError
from agent.web import LOCAL_HOSTS, create_app

# The built React app, when the agent runs from its repository.
FRONTEND = Path(__file__).resolve().parents[2] / "frontend" / "dist"

# How long the web server waits for open requests once it is told to stop. An open page keeps one
# open for as long as it is shown, so without a limit it would never stop (WEB-01). Docker kills a
# container after 10 seconds.
STOP_SECONDS = 5


async def add_server(app: Application, args: argparse.Namespace) -> None:
    key_path = args.key.expanduser().resolve()
    # A key that would be refused is known before the host key is compared (SRV-01).
    check_key_file(key_path)
    host_key = await HostKey.fetch(args.address, args.port)
    print(f"Host key fingerprint: {host_key.fingerprint} ({host_key.algorithm})")
    print(f"On the server, ssh-keygen -lf {host_key.server_file} prints it.")
    if input("Does it match the server? [yes/no] ").strip().lower() != "yes":
        raise ServerError("The host key was not confirmed")
    app.register(
        Server(args.name, args.address, args.user, key_path, host_key.public_key, args.port)
    )
    print(f"Registered {args.name}")
    _offer_checks_of_all_servers(app, args.name)
    await _test_connection(app, args.name)


def _offer_checks_of_all_servers(app: Application, server: str) -> None:
    """Ask whether each check applied to all servers applies to the new server too (SRV-04).

    None is applied unasked: "all servers" were the servers registered when it was chosen.
    """
    for check in app.checks.activated_on_all_servers():
        shown = f"{_shown(check.name)} version {check.version}"
        question = f"Check {shown} is applied to all servers. Apply it to {server} too? [yes/no] "
        if input(question).strip().lower() == "yes":
            app.checks.activate(check.name, check.version, server)
            print(f"Applied {shown} to {server}")


async def test_server(app: Application, args: argparse.Namespace) -> None:
    await _test_connection(app, args.name)


async def list_servers(app: Application, args: argparse.Namespace) -> None:
    for server in app.servers.all():
        print(f"{server.name}  {server.user}@{server.address}:{server.port}")


async def remove_server(app: Application, args: argparse.Namespace) -> None:
    app.unregister(args.name)
    print(f"Removed {args.name}")


async def list_checks(app: Application, args: argparse.Namespace) -> None:
    for check in app.checks.all():
        activation = app.checks.activation(check.name, check.version)
        print(f"{_shown(check.name)}  version {check.version}  by {check.author}  {activation}")


async def show_check(app: Application, args: argparse.Namespace) -> None:
    _print_check(app, args.name, args.version)


async def try_check(app: Application, args: argparse.Namespace) -> None:
    """Show the verdict of a version on a server, which activating it needs (SRV-04)."""
    trial = app.try_check(args.name, args.version, args.server)
    print(_describe_trial(trial))
    if not trial.ran:
        raise CheckError("The check could not run, so this does not count as having seen it")


async def activate_check(app: Application, args: argparse.Namespace) -> None:
    # Only a registered server can be named (SEC-02).
    server = app.servers.get(args.server).name if args.server else None
    where = server or "all servers"
    # The administrator sees the check before deciding (SRV-04).
    _print_check(app, args.name, args.version)
    if app.checks.needs_trial(args.name, args.version):
        # The store refuses it too. Told before the question, not after the answer.
        raise CheckError(
            "It has to be tried on a server first: vuln-agent check try"
            f" {_shown(args.name)} {args.version} --server NAME"
        )
    if input(f"Activate it on {where}? [yes/no] ").strip().lower() != "yes":
        raise CheckError("The activation was not confirmed")
    app.checks.activate(args.name, args.version, server)
    print(f"Activated {_shown(args.name)} version {args.version} on {where}")


async def dismiss_check(app: Application, args: argparse.Namespace) -> None:
    app.checks.dismiss(args.name, args.version)
    print(f"Dismissed {args.name} version {args.version}")


async def deactivate_check(app: Application, args: argparse.Namespace) -> None:
    app.checks.deactivate(args.name, args.version, args.server)
    print(f"Deactivated {args.name} version {args.version} on {args.server or 'all servers'}")


async def list_facts(app: Application, args: argparse.Namespace) -> None:
    for title, specs in (("Collected", app.facts.all()), ("Proposed", app.facts.proposals())):
        print(f"{title}:")
        for spec in specs:
            print(f"  {_describe_fact(spec)}")
            if spec.reason:
                print(f"    reason: {_shown(spec.reason)}")


async def accept_fact(app: Application, args: argparse.Namespace) -> None:
    app.facts.accept(args.name, root=args.root)
    print(f"Accepted {_shown(args.name)}. It is collected from the next scan on.")


async def reject_fact(app: Application, args: argparse.Namespace) -> None:
    app.facts.reject(args.name)
    print(f"Rejected {args.name}")


async def print_sudo_rules(app: Application, args: argparse.Namespace) -> None:
    files = [spec.subject for spec in app.facts.all() if spec.probe == "file"]
    print(render_sudo_rules(app.servers.get(args.name), files), end="")


async def scan(app: Application, args: argparse.Namespace) -> None:
    names = args.names or [server.name for server in app.servers.all()]
    for report in await app.scanner.scan(names):
        print(format_report(report))


async def show_impact(app: Application, args: argparse.Namespace) -> None:
    """The servers a vulnerability affects and what each needs (#59, #62)."""
    print(_shown_lines(format_impact(app.remediation.impact(args.advisory))))
    if why := app.remediation.about(args.advisory).plain:
        print(f"\nWhy, in the words of the vulnerability data:\n{_shown_lines(why)}")


async def show_runbook(app: Application, args: argparse.Namespace) -> None:
    """The runbook of each affected server, or of one (#61, #62). It is printed, never run.

    With --explain, the model of VULN_AGENT_TASK_MODEL adds an explanation apart from the
    commands. Without it, no model is called.
    """
    runbooks = app.remediation.runbooks_for(args.advisory, args.server)
    explainer = RunbookExplainer(task_model(), ModelCallLog(app.database)) if args.explain else None
    for runbook in runbooks:
        if explainer is not None:
            runbook = await explainer.explain(runbook, app.remediation.summary(runbook))
        print(_shown_lines(runbook.markdown()))


async def scheduled_scan(app: Application, args: argparse.Namespace) -> None:
    # The results are posted in the chat either way; the channels tell them too (WEB-02).
    channels = args.notify or []
    for report in await app.scheduled_scan.run(channels, collect=not args.advisories_only):
        print(f"{report.server}: {report.status}")


async def classify(app: Application, args: argparse.Namespace) -> None:
    """Classify the new vulnerabilities, have checks written and tell the result (AGT-05). An
    administrator runs it when they do not want to wait for the one the web process runs.

    Without VULN_AGENT_NEW_SINCE nothing runs. Without VULN_AGENT_TASK_MODEL it still runs, asks
    no model and says so: code answers "matching is enough" for the vulnerabilities found until a
    model is set (2026-12-20), and earlier answers still count.
    """
    since = new_since()
    limit = classify_limit()
    if task_model() is None:
        print(
            'VULN_AGENT_TASK_MODEL is not set, so no model is asked: code answers "matching is'
            ' enough" for the vulnerabilities found until it is set to the model for automatic'
            " tasks. No other model is used (MDL-04)."
        )
    run = await app.classify(since, args.notify or [], limit)
    print(_shown_lines(run.message))
    tells = []
    if run.posted:
        tells.append(f"posted in {_main_conversations(run.posted)}")
    if run.channels:
        tells.append(f"sent to {', '.join(run.channels)}")
    print(f"The result was {' and '.join(tells)}." if tells else "Nobody else was told the result.")


async def serve_web(app: Application, args: argparse.Namespace) -> None:
    # It listens only on this computer: others come through a proxy in front that gives HTTPS
    # (WEB-01). A trusted proxy, such as VS Code port forwarding, may bring other host names.
    hosts = [*LOCAL_HOSTS, *args.allow_host]
    signing_in = production()
    # The scheduled scan runs in this process (OPS-01), with or without channels: the chat tells
    # its results too (WEB-02). Settings that cannot be used stop the start, rather than a scan
    # finding something hours later that it cannot tell.
    channels = scan_channels()
    hours = scan_hours()
    summary_tokens()
    # New vulnerabilities are classified in it too, and checks written, once a model and a date
    # are set (AGT-05). They tell their results where the scans do.
    classifying = classify_hours()
    for each in (classify_limit, check_limit, classify_tokens):
        each()
    unset = first_missing("VULN_AGENT_TASK_MODEL", "VULN_AGENT_NEW_SINCE")
    since = new_since() if unset is None else None
    for name in channels:
        if name not in CHANNELS:
            raise ValueError(f"VULN_AGENT_SCAN_NOTIFY names an unknown channel: {name}")
        if (missing := CHANNELS[name].missing_setting()) is not None:
            raise ValueError(f"Set {missing} for VULN_AGENT_SCAN_NOTIFY to use {name}")
    # Conversations are kept in the database, so they survive a restart (#46).
    async with app.database.checkpointer() as checkpointer:
        web = create_app(
            app,
            frontend=FRONTEND,
            hosts=hosts,
            checkpointer=checkpointer,
            scan_hours=hours,
            scan_channels=channels,
            production=signing_in,
        )
        if not signing_in:
            # For developing on this computer only (WEB-01).
            print(
                "Development mode (VULN_AGENT_PRODUCTION=false): nobody signs in, and whoever"
                " opens the page acts as the first administrator. Do not let others reach it."
            )
            if args.allow_host:
                print(
                    f"Whoever reaches it as {', '.join(args.allow_host)} is an administrator too:"
                    " make sure only you can."
                )
        if app.page_user() is None:
            print(
                "There is no administrator yet. Make one with: vuln-agent user create-admin LOGIN"
            )
        config = uvicorn.Config(
            web, host="127.0.0.1", port=args.port, timeout_graceful_shutdown=STOP_SECONDS
        )
        server = uvicorn.Server(config)
        # Results go to every approved user's main conversation, but those who stopped them.
        receivers = len(app.result_recipients())
        tells = [
            *([f"post their results in {_main_conversations(receivers)}"] if receivers else []),
            *([f"tell: {', '.join(channels)}"] if channels else []),
        ]
        if tells:
            print(f"Scheduled scans run every {hours:g} hours. They {' and '.join(tells)}.")
        else:
            print(
                "Scheduled scans have nobody to tell: they wait until a user receives their"
                " results in the main conversation or VULN_AGENT_SCAN_NOTIFY names a channel."
            )
        if since is None:
            print(f"New vulnerabilities are not classified automatically: set {unset}.")
        else:
            print(
                f"New vulnerabilities published after {since} are classified every"
                f" {classifying:g} hours, and checks are written as drafts for those that need one."
            )
        print(f"Open http://127.0.0.1:{args.port} on this computer.")
        timers = [asyncio.create_task(app.scan_timer(channels, hours).run_forever())]
        if since is not None:
            timer = app.classification_timer(since, channels, classifying)
            timers.append(asyncio.create_task(timer.run_forever()))
        try:
            await server.serve()
        finally:
            for running in timers:
                running.cancel()
            for running in timers:
                with contextlib.suppress(asyncio.CancelledError):
                    await running


def _main_conversations(users: int) -> str:
    if users == 1:
        return "the main conversation of 1 user"
    return f"the main conversations of {users} users"


async def update_nvd(app: Application, args: argparse.Namespace) -> None:
    """Download NVD's records, for software OSV does not cover (#108). Nothing is matched yet."""
    downloaded = await app.nvd_updater.update()
    print(
        f"The NVD data is up to date: downloaded {len(downloaded)} files, and"
        f" {app.nvd.count()} CVEs with an application CPE are kept."
    )
    print("This product uses data from the NVD but is not endorsed or certified by the NVD.")


async def upgrade_database(app: Application, args: argparse.Namespace) -> None:
    owner_url = database_owner_url()
    upgrade(owner_url, database_app_role())
    created = app.database.ensure_partitions()
    # As the owner: the app role cannot move records out of its own reach (#120). The months are
    # read first, which is safe: a server's latest snapshot only ever moves to a later month.
    archived = archive_partitions(owner_url, keep={"snapshots": app.snapshots.latest_months()})
    print(
        f"The database is up to date. Created {created} monthly partitions and moved {archived}"
        f" older than {MONTHS_KEPT} months to the archive schema."
    )


async def create_admin(app: Application, args: argparse.Namespace) -> None:
    user = app.users.create_admin(args.login)
    print(f"Created the administrator {user.login}. They approve other users on the web page.")
    _print_setup_code(user.login, app.authenticator.setup_code(user.id, actor=None))


async def make_setup_code(app: Application, args: argparse.Namespace) -> None:
    user = app.users.find(args.login)
    _print_setup_code(user.login, app.authenticator.setup_code(user.id, actor=None))


def _print_setup_code(login: str, code: str) -> None:
    # The code is for the person at this terminal to hand over, and goes nowhere else (WEB-01).
    print(
        f"Give {login} this one-time setup code. Within 24 hours, on the web page's setup screen,"
        f" it sets a new password and authenticator app:\n\n  {code}\n\n"
        "An earlier setup code of theirs stops working. Their sessions end when they use it."
    )


async def list_users(app: Application, args: argparse.Namespace) -> None:
    for user in app.users.all():
        print(f"{user.login}  {user.role}  {user.status}")


async def list_memory(app: Application, args: argparse.Namespace) -> None:
    user = app.users.find(args.user)
    settings = app.preferences.get(user.id)
    if not settings:
        print(f"{user.login} has no saved answer settings.")
    for key, value in settings.items():
        print(f"{key}={value}")


async def clear_memory(app: Application, args: argparse.Namespace) -> None:
    user = app.users.find(args.user)
    app.preferences.clear(user.id)
    print(f"Cleared the saved answer settings of {user.login}.")


async def _test_connection(app: Application, name: str) -> None:
    """Log in and read the operating system, as a scan would (SRV-01)."""
    try:
        system = await app.test_connection(name)
    except UnknownError as error:
        unknown = error.unknown
        raise ServerError(
            f"Could not connect to {name}: {unknown.reason} ({unknown.detail})."
            f" Fix it and run vuln-agent server test {name}"
        ) from None
    # The label comes from the server (SEC-06).
    print(f"Connected: {_shown(system.label)}, kernel {_shown(system.running_kernel)}")


def _print_check(app: Application, name: str, version: int) -> None:
    """Show a version as the administrator should see it before activating it (SRV-04)."""
    check = app.checks.get(name, version)
    activation = app.checks.activation(name, version)
    print(f"{_shown(check.name)} version {check.version} by {check.author}: {activation}")
    print(f"Runs {_where_it_runs(check)}")
    print("Source:")
    # Split as the interpreter does, so the numbers are those of its messages.
    lines = check.source.split("\n")
    for number, line in enumerate(lines, start=1):
        print(f"  {number:>3}  {_shown(line)}")
    if unusual := UnusualCharacter.find_in(check.source):
        print("Characters outside ASCII, which may look like other letters:")
        for found in unusual:
            print(f"  line {found.line}: {_shown(found.character)} ({found.code} {found.name})")
    if (in_use := app.checks.in_use_before(name, version)) is not None:
        servers = ", ".join(app.checks.activation(name, in_use.version).servers)
        print(f"Changes from version {in_use.version}, in use on {servers}:")
        if in_use.advisories != check.advisories:
            print(f"  Version {in_use.version} runs {_where_it_runs(in_use)}")
        for line in difflib.unified_diff(in_use.source.split("\n"), lines, lineterm="", n=1):
            print(f"  {_shown(line)}")
    else:
        print("No older version is in use")
    print("Examples it was verified on:")
    octal = {spec.name for spec in app.facts.all() if spec.octal}
    for example in app.checks.examples(name, version):
        facts = [
            f"{_shown(n)}={_shown(f'0o{v:o}' if n in octal and isinstance(v, int) else repr(v))}"
            for n, v in example.snapshot.facts.items()
        ]
        packages = [
            _shown(f"{p.ecosystem}/{p.name} {p.version}")
            for p in example.snapshot.inventory.packages
        ]
        print(f"  {example.expected}: {', '.join(facts + packages) or 'nothing'}")
    if trials := app.checks.trials(name, version):
        print("Verdicts on servers:")
        for trial in trials:
            print(f"  {_describe_trial(trial)}")
    else:
        print("Not tried on any server")


def _describe_trial(trial: CheckTrial) -> str:
    """One line on what a version made of a server (SRV-04)."""
    result, unknown = trial.result, trial.result.unknown
    parts = [f"{result.server}: {result.status}"]
    if unknown is not None:
        why = f"{unknown.reason}, {unknown.detail}" if unknown.detail else str(unknown.reason)
        parts.append(f"because of {unknown.subject} ({why})")
    if trial.collected_at is not None:
        parts.append(f"on the snapshot of {trial.collected_at.astimezone(UTC):%Y-%m-%d %H:%M} UTC")
    if not trial.applies:
        parts.append("but matching finds none of its vulnerabilities there, so it would not run")
    if trial.by_code:
        # It does not count: an administrator still has to try it (2026-12-21).
        parts.append("(run by code when it was written)")
    return _shown(" ".join(parts))


def _where_it_runs(check: Check) -> str:
    """On which of the servers a check is active on it runs (CHK-03)."""
    if not check.advisories:
        return "on every server it is active on, patched ones too"
    return f"only where matching finds {' or '.join(map(_shown, check.advisories))}"


def _describe_fact(spec: FactSpec) -> str:
    shape = f"list of {spec.type}" if spec.many else str(spec.type)
    if spec.choices:
        shape += f" ({', '.join(spec.choices)})"
    parts = [spec.name, shape, spec.probe, spec.subject]
    parts += [f"key={spec.key}"]
    parts += [flag for flag, on in (("root", spec.root), ("secret", spec.secret)) if on]
    return "  ".join(_shown(part) for part in parts if not part.endswith("="))


def _shown_lines(text: str) -> str:
    """Like _shown, line by line: the text may hold data from servers or a model (SEC-06)."""
    return "\n".join(_shown(line) for line in text.splitlines())


def _shown(text: str) -> str:
    """Escape control characters in text the model may have written (SEC-06)."""
    return "".join(char if char.isprintable() else repr(char)[1:-1] for char in text)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vuln-agent")
    commands = parser.add_subparsers(required=True, metavar="COMMAND")

    server = commands.add_parser("server", help="manage registered servers")
    actions = server.add_subparsers(required=True, metavar="ACTION")
    add = actions.add_parser("add", help="register a server")
    add.add_argument("name")
    add.add_argument("address")
    add.add_argument("--user", required=True, help="the scan account on the server")
    add.add_argument("--key", required=True, type=Path, help="path of the SSH private key")
    add.add_argument("--port", type=int, default=22)
    add.set_defaults(handler=add_server)
    actions.add_parser("list", help="list servers").set_defaults(handler=list_servers)
    test = actions.add_parser("test", help="log in to a registered server and read its system")
    test.add_argument("name")
    test.set_defaults(handler=test_server)
    remove = actions.add_parser("remove", help="unregister a server")
    remove.add_argument("name")
    remove.set_defaults(handler=remove_server)

    check = commands.add_parser("check", help="manage checks and their activation (SRV-04)")
    actions = check.add_subparsers(required=True, metavar="ACTION")
    actions.add_parser("list", help="list every version").set_defaults(handler=list_checks)
    show = actions.add_parser("show", help="show a version, its changes and its examples")
    trial = actions.add_parser("try", help="see its verdict on a server's latest snapshot")
    trial.add_argument("--server", required=True, help="the registered server to judge")
    activate = actions.add_parser("activate", help="apply a version written by the model")
    scope = activate.add_mutually_exclusive_group(required=True)
    scope.add_argument("--all", action="store_true", help="apply to all servers")
    scope.add_argument("--server", help="apply to this server")
    dismiss = actions.add_parser("dismiss", help="leave a version inactive")
    deactivate = actions.add_parser("deactivate", help="stop applying a version")
    deactivate.add_argument("--server", help="default: everywhere")
    for action, handler in (
        (show, show_check),
        (trial, try_check),
        (activate, activate_check),
        (dismiss, dismiss_check),
        (deactivate, deactivate_check),
    ):
        action.add_argument("name")
        action.add_argument("version", type=int)
        action.set_defaults(handler=handler)

    fact = commands.add_parser("fact", help="review the fact catalog (CHK-06)")
    actions = fact.add_subparsers(required=True, metavar="ACTION")
    actions.add_parser("list", help="list facts and proposals").set_defaults(handler=list_facts)
    for name, handler, text in (
        ("accept", accept_fact, "collect a proposed fact"),
        ("reject", reject_fact, "drop a proposed fact"),
    ):
        action = actions.add_parser(name, help=text)
        action.add_argument("name")
        action.set_defaults(handler=handler)
        if name == "accept":
            action.add_argument(
                "--root", action="store_true", help="read it as root, through a sudo rule"
            )

    rules = commands.add_parser(
        "sudo-rules", help="print the sudo rules that let a server's scan account read as root"
    )
    rules.add_argument("name")
    rules.set_defaults(handler=print_sudo_rules)

    scan_parser = commands.add_parser("scan", help="collect servers and report vulnerabilities")
    scan_parser.add_argument("names", nargs="*", metavar="NAME", help="default: all servers")
    scan_parser.set_defaults(handler=scan)

    impact = commands.add_parser(
        "impact", help="show the servers a vulnerability affects and what each needs"
    )
    impact.add_argument("advisory", metavar="ADVISORY", help="a CVE or OSV id")
    impact.set_defaults(handler=show_impact)
    runbook = commands.add_parser(
        "runbook", help="print what to run to fix a vulnerability; nothing is run"
    )
    runbook.add_argument("advisory", metavar="ADVISORY", help="a CVE or OSV id")
    runbook.add_argument("server", nargs="?", metavar="SERVER", help="default: every one affected")
    runbook.add_argument(
        "--explain",
        action="store_true",
        help="add an explanation by the model of VULN_AGENT_TASK_MODEL",
    )
    runbook.set_defaults(handler=show_runbook)

    scheduled = commands.add_parser(
        "scheduled-scan",
        help="scan all servers and post new results in the chat's main conversation",
    )
    scheduled.add_argument(
        "--notify",
        action="append",
        choices=CHANNELS,
        help="also tell this channel; can be repeated",
    )
    scheduled.add_argument(
        "--advisories-only",
        action="store_true",
        help="update vulnerability data and judge the latest snapshots without connecting",
    )
    scheduled.set_defaults(handler=scheduled_scan)

    classifying = commands.add_parser(
        "classify",
        help="ask the model which new vulnerabilities need a check, have it write those as drafts,"
        " and post the result in the chat's main conversation (AGT-05)",
    )
    classifying.add_argument(
        "--notify",
        action="append",
        choices=CHANNELS,
        help="also tell this channel; can be repeated",
    )
    classifying.set_defaults(handler=classify)

    db = commands.add_parser("db", help="manage the database")
    actions = db.add_subparsers(required=True, metavar="ACTION")
    actions.add_parser(
        "upgrade",
        help="apply migrations, create the coming monthly partitions and archive old ones",
    ).set_defaults(handler=upgrade_database)

    nvd = commands.add_parser("nvd", help="manage the NVD vulnerability data")
    actions = nvd.add_subparsers(required=True, metavar="ACTION")
    actions.add_parser(
        "update", help="download NVD's records for software OSV does not cover"
    ).set_defaults(handler=update_nvd)

    user = commands.add_parser("user", help="manage users of the web page")
    actions = user.add_subparsers(required=True, metavar="ACTION")
    admin = actions.add_parser(
        "create-admin", help="add the first administrator; later ones are approved on the web page"
    )
    admin.add_argument("login")
    admin.set_defaults(handler=create_admin)
    setup = actions.add_parser(
        "setup-code",
        help="make a one-time code to set a new password and authenticator app (WEB-01)",
    )
    setup.add_argument("login")
    setup.set_defaults(handler=make_setup_code)
    actions.add_parser("list", help="list users").set_defaults(handler=list_users)

    memory = commands.add_parser("memory", help="see or clear what is remembered of a user (#47)")
    actions = memory.add_subparsers(required=True, metavar="ACTION")
    shown = actions.add_parser("list", help="show a user's saved answer settings")
    shown.add_argument("--user", required=True, metavar="LOGIN")
    shown.set_defaults(handler=list_memory)
    cleared = actions.add_parser("clear", help="forget a user's saved answer settings")
    cleared.add_argument("--user", required=True, metavar="LOGIN")
    cleared.set_defaults(handler=clear_memory)

    web = commands.add_parser("web", help="open the web interface on this computer")
    web.add_argument("--port", type=int, default=8000)
    web.add_argument(
        "--allow-host",
        action="append",
        default=[],
        metavar="NAME",
        help="also accept this host name, for a proxy you trust; can be repeated",
    )
    web.set_defaults(handler=serve_web)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    load_dotenv(find_dotenv(usecwd=True))
    configure_tracing()
    try:
        data = data_dir()
        # Connects on first use: commands that do not touch the database work without it.
        database = Database(database_url())
        # psycopg cannot run async on Windows' default event loop (#46).
        loop = asyncio.SelectorEventLoop if sys.platform == "win32" else None
        try:
            asyncio.run(args.handler(Application(data, database), args), loop_factory=loop)
        finally:
            database.close()
    except (
        AdvisoryError,
        ServerError,
        UnknownError,
        CheckError,
        FactError,
        NotificationError,
        DatabaseError,
        UserError,
        ValueError,
        RemediationError,
    ) as error:
        print(f"vuln-agent: {error}", file=sys.stderr)
        return 1
    return 0
