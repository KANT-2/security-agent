"""The vuln-agent command. Works without a model or a web page (CHK-05)."""

import argparse
import asyncio
import sys
from pathlib import Path

from dotenv import find_dotenv, load_dotenv

from agent.access import HostKey, render_root_helper
from agent.application import Application
from agent.notify import CHANNELS, NotificationError
from agent.results import UnknownError, format_report
from agent.servers import Server, ServerError
from agent.settings import data_dir


async def add_server(app: Application, args: argparse.Namespace) -> None:
    host_key = await HostKey.fetch(args.address, args.port)
    print(f"Host key fingerprint: {host_key.fingerprint}")
    if input("Does it match the server? [yes/no] ").strip().lower() != "yes":
        raise ServerError("The host key was not confirmed")
    key_path = args.key.expanduser().resolve()
    app.register(
        Server(args.name, args.address, args.user, key_path, host_key.public_key, args.port)
    )
    print(f"Registered {args.name}")
    system = await app.test_connection(args.name)
    print(f"Connected: {system.label}")


async def list_servers(app: Application, args: argparse.Namespace) -> None:
    for server in app.servers.all():
        approved = "approved" if app.approvals.is_approved(server) else "not approved"
        print(f"{server.name}  {server.user}@{server.address}:{server.port}  {approved}")


async def remove_server(app: Application, args: argparse.Namespace) -> None:
    app.servers.remove(args.name)
    app.approvals.revoke(args.name)
    print(f"Removed {args.name}")


async def approve_server(app: Application, args: argparse.Namespace) -> None:
    app.approvals.approve(app.servers.get(args.name))
    print(f"Approved {args.name} for checks written by the model")


async def revoke_server(app: Application, args: argparse.Namespace) -> None:
    app.approvals.revoke(args.name)
    print(f"Revoked the approval of {args.name}")


async def print_root_helper(app: Application, args: argparse.Namespace) -> None:
    print(render_root_helper(app.servers.get(args.name)))


async def scan(app: Application, args: argparse.Namespace) -> None:
    names = args.names or [server.name for server in app.servers.all()]
    for report in await app.scanner.scan(names):
        print(format_report(report))


async def scheduled_scan(app: Application, args: argparse.Namespace) -> None:
    for report in await app.scheduled_scan.run(args.notify):
        print(f"{report.server}: {report.status}")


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
    for name, handler, text in (
        ("remove", remove_server, "unregister a server"),
        ("approve", approve_server, "allow checks written by the model on a server"),
        ("revoke", revoke_server, "withdraw that approval"),
    ):
        action = actions.add_parser(name, help=text)
        action.add_argument("name")
        action.set_defaults(handler=handler)

    helper = commands.add_parser("root-helper", help="print the read helper to install on a server")
    helper.add_argument("name")
    helper.set_defaults(handler=print_root_helper)

    scan_parser = commands.add_parser("scan", help="match packages against known vulnerabilities")
    scan_parser.add_argument("names", nargs="*", metavar="NAME", help="default: all servers")
    scan_parser.set_defaults(handler=scan)

    scheduled = commands.add_parser(
        "scheduled-scan", help="scan all servers and report new results"
    )
    scheduled.add_argument(
        "--notify", action="append", required=True, choices=CHANNELS, help="can be repeated"
    )
    scheduled.set_defaults(handler=scheduled_scan)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    load_dotenv(find_dotenv(usecwd=True))
    try:
        asyncio.run(args.handler(Application(data_dir()), args))
    except (ServerError, UnknownError, NotificationError, ValueError) as error:
        print(f"vuln-agent: {error}", file=sys.stderr)
        return 1
    return 0
