import asyncio
import json
from unittest.mock import create_autospec

from agent.access import CommandResult, OperatingSystem, RootReader, SshSession, Target, commands
from agent.packages import COLLECTORS, Package
from agent.results import Unknown, UnknownReason
from agent.servers import Server

ROOTS = ("/srv", "/home", "/usr/lib")
SERVER = Server("web1", "web1.internal", "scan", "/keys/scan", "ssh-ed25519 AAAA", 22, ROOTS)
UBUNTU = OperatingSystem("ubuntu", "24.04", "Ubuntu 24.04 LTS", "6.8.0-45-generic")
API = "/srv/api"
WORKER = "/srv/worker"
RUNTIME = "/home/deploy/.dotnet/shared/Microsoft.NETCore.App/8.0.0"


def file(path, contents):
    """One deps.json as find_dotnet_packages prints it."""
    return f"\x1e{path}\n{contents}\n\x1e\n"


def deps(libraries):
    """A deps.json as the .NET SDK writes it, cut down."""
    return json.dumps(
        {
            "runtimeTarget": {"name": ".NETCoreApp,Version=v8.0", "signature": ""},
            "targets": {".NETCoreApp,Version=v8.0": {}},
            "libraries": libraries,
        },
        indent=2,
    )


# A framework-dependent application, with its own project and an assembly referenced by file.
API_DEPS = deps(
    {
        "Api/1.0.0": {"type": "project", "serviceable": False, "sha512": ""},
        "Newtonsoft.Json/12.0.3": {
            "type": "package",
            "serviceable": True,
            "sha512": "sha512-secret+hash==",
            "path": "newtonsoft.json/12.0.3",
        },
        "System.Text.Json/8.0.0": {"type": "Package"},
        "Legacy.Tools/1.0.0.0": {"type": "reference", "serviceable": False, "sha512": ""},
        "Microsoft.AspNetCore.DataProtection/8.0.0.0": {"type": "referenceassembly"},
    }
)
# A self-contained application carries its runtime as runtimepack.<package>.
WORKER_DEPS = deps(
    {
        "Worker/1.0.0": {"type": "project"},
        "runtimepack.Microsoft.NETCore.App.Runtime.linux-x64/8.0.0": {"type": "runtimepack"},
        "Newtonsoft.Json/13.0.3": {"type": "package"},
    }
)
# A runtime installed by hand, as dotnet-install.sh does.
RUNTIME_DEPS = deps({"Microsoft.NETCore.App.Runtime.linux-x64/8.0.0": {"type": "package"}})

SEARCH = (
    file(f"{API}/Api.deps.json", API_DEPS)
    + file(f"{WORKER}/Worker.deps.json", WORKER_DEPS)
    + file(f"{WORKER}/Tool.deps.json", WORKER_DEPS)
    + file("/srv/broken/Broken.deps.json", '{"libraries": {"A/1.0.0": {"type": "pack')
    + file("/srv/empty/Empty.deps.json", '{"runtimeTarget": {}}')
    + "#searched\t/srv\n"
    + file(f"{RUNTIME}/Microsoft.NETCore.App.deps.json", RUNTIME_DEPS)
    + "#searched\t/home\n"
    + file(
        "/usr/lib/dotnet/shared/Microsoft.NETCore.App/8.0.4/Microsoft.NETCore.App.deps.json",
        deps({"Microsoft.NETCore.App.Runtime.ubuntu.24.04-x64/8.0.4": {"type": "package"}}),
    )
    + "#searched\t/usr/lib\n"
)


def collect(stdout, exit_code=0):
    session = create_autospec(SshSession, instance=True)
    session.run.return_value = CommandResult(exit_code, stdout, "")
    target = Target(SERVER, session, create_autospec(RootReader, instance=True))
    inventory = asyncio.run(COLLECTORS["dotnet"].collect(target, UBUNTU))
    return inventory, [call.args[0] for call in session.run.call_args_list]


def test_packages_of_every_application_and_runtime_are_found():
    """Each package in the folder of its application, once however many files list it."""
    inventory, sent = collect(SEARCH)
    assert sent == [commands.find_dotnet_packages(ROOTS)]
    assert inventory.packages == (
        Package("NuGet", "Microsoft.NETCore.App.Runtime.linux-x64", "8.0.0", RUNTIME),
        Package("NuGet", "Microsoft.NETCore.App.Runtime.linux-x64", "8.0.0", WORKER),
        Package("NuGet", "Newtonsoft.Json", "12.0.3", API),
        Package("NuGet", "Newtonsoft.Json", "13.0.3", WORKER),
        Package("NuGet", "System.Text.Json", "8.0.0", API),
    )


def test_projects_and_assemblies_referenced_by_file_are_left_out():
    """They are not NuGet packages, and a runtime pack is named without its prefix."""
    inventory, _ = collect(SEARCH)
    names = {p.name for p in inventory.packages}
    assert not names & {"Api", "Worker", "Legacy.Tools", "Microsoft.AspNetCore.DataProtection"}
    assert not [name for name in names if name.startswith("runtimepack.")]


def test_only_name_and_version_are_kept():
    """Nothing else of deps.json reaches the inventory (CHK-06)."""
    inventory, _ = collect(SEARCH)
    assert "secret" not in repr(inventory)
    assert "newtonsoft.json/12.0.3" not in repr(inventory)


def test_dotnet_of_the_distribution_is_left_out():
    """Ubuntu's dotnet8 in /usr/lib/dotnet (VUL-04)."""
    inventory, _ = collect(SEARCH)
    assert not [p for p in inventory.packages if p.location.startswith("/usr/lib")]


def test_unreadable_files_are_counted():
    """A file without libraries lists none; one that is not JSON may hide packages."""
    inventory, _ = collect(SEARCH)
    assert inventory.unknowns == (
        Unknown(".NET packages", UnknownReason.INCOMPLETE, "1 deps.json files could not be read"),
    )


def test_places_not_searched_in_time_are_reported():
    cut = SEARCH[: SEARCH.index("#searched\t/srv")]
    inventory, _ = collect(cut, exit_code=124)
    assert len(inventory.packages) == 4
    assert (
        Unknown(".NET packages in /home", UnknownReason.INCOMPLETE, "not searched within 5 minutes")
        in inventory.unknowns
    )
