import ast
import inspect
import re
import shlex
from pathlib import Path

import pytest

from agent.access import ReadCommand, commands

LIBRARY_SEARCHES = [
    commands.find_python_packages,
    commands.find_npm_packages,
    commands.find_ruby_packages,
    commands.find_php_packages,
    commands.find_dotnet_packages,
    commands.find_programs,
    commands.find_known_programs,
    commands.find_java_packages,
]

# Every command, with the program it starts, reviewed to only read. None: not written yet.
REVIEWED = {
    "os_release": "sh",
    "list_dpkg_packages": "env",
    "list_apt_origins": "sh",
    "list_rpm_packages": "env",
    "list_apk_packages": "env",
    "list_unmanaged_software": "sh",
    "list_containers": "sh",
    "container_packages": "env",
    "docker_layers": "env",
    "root_library_names": "env",
    "docker_containers": "env",
    "podman_containers": "env",
    "podman_mounts": "env",
    "find_python_packages": "nice",
    "find_npm_packages": "nice",
    "find_ruby_packages": "nice",
    "find_php_packages": "nice",
    "find_dotnet_packages": "nice",
    "find_programs": "nice",
    "find_known_programs": "nice",
    "find_java_packages": "nice",
    "server_state": "sh",
    "login_sessions": "sh",
    "sudo_allows": "env",
    "sshd_logins": "sh",
    "sshd_settings": "env",
    "root_file_status": "env",
    "file_status": "env",
    "samba_settings": "sh",
    "bind_settings": "sh",
    "tomcat_files": "sh",
    "nginx_files": "sh",
    "service_status": "sh",
    "running_services": "systemctl",
    "kernel_setting": "env",
    "user_namespaces": "sh",
    "kernel_modules": "sh",
    "blocked_modules": "sh",
}

# Programs and shell words that change something. Service managers may only be asked for a state:
# systemctl show, is-active or list-units, and rc-service --exists or status. modprobe may only show its
# configuration, and sysctl is not used. The scripts' own redirections to
# /dev/null, and `command -v`, which only looks a program up, are taken out first.
WRITES = re.compile(
    r"(^|[\s;|&(])(rm|mv|cp|dd|tee|chmod|chown|touch|mkdir|ln|install|kill|apt-get|yum|dnf|"
    r"zypper|apk add|reboot|shutdown|sed -i|sysctl|insmod|rmmod)\b"
    r"|(^|[\s;|&(])modprobe\b(?!\s+--showconfig[\s)])"
    r"|(^|[\s;|&(])systemctl\b(?!\s+(show|is-active|list-units)\s)"
    r"|(^|[\s;|&(])rc-service\b(?!\s+(--exists\s+\S+|\S+\s+status)(\s|$))"
    r"|>>?\s*[^&\s=]"
)


def runs(command, words):
    """Whether `command` runs `words` as they are: last, or in its shell script, quoted."""
    if command.arguments[:2] == ("sh", "-c"):
        return shlex.join(words) in command.arguments[2]
    return command.arguments[-len(words) :] == words


def built(name):
    function = getattr(commands, name)
    arguments = ["/srv"] if inspect.signature(function).parameters else []
    if name == "container_packages":
        arguments = [commands.DOCKER_LAYERS]
    if name == "service_status":
        arguments = ["sshd"]
    if name == "kernel_setting":
        arguments = ["net.ipv4.tcp_sack"]
    if name == "sudo_allows":
        arguments = [(commands.SSHD, "-T")]
    if name in {search.__name__ for search in LIBRARY_SEARCHES}:
        arguments = [["/srv"]]
    return function(*arguments)


def test_every_command_only_reads():
    """Compare every command in commands.py with a reviewed list."""
    found = {
        name
        for name, function in inspect.getmembers(commands, inspect.isfunction)
        if not name.startswith("_") and function.__module__ == commands.__name__
    }
    assert found == set(REVIEWED)
    for name, program in REVIEWED.items():
        if program is None:
            with pytest.raises(NotImplementedError):
                built(name)
            continue
        command = built(name)
        assert isinstance(command, ReadCommand)
        assert command.arguments[0] == program
        assert command.timeout_seconds > 0
        text = " ".join(command.arguments).replace(">/dev/null", "").replace("2>&1", "")
        text = re.sub(r"command -v \S+", "", text)
        assert not WRITES.search(text), name


def test_only_commands_with_their_sudo_rule_run_anything_as_root():
    """SRV-05: a command that starts sudo carries the rule it runs, and runs exactly that rule
    without asking for a password. sudo_allows only asks sudo, and runs nothing."""
    for name, program in REVIEWED.items():
        if program is None or name == "sudo_allows":
            continue
        command = built(name)
        text = " ".join(command.arguments)
        uses_sudo = re.search(r"(^|[\s;|&(])sudo\s", text) is not None
        assert uses_sudo == bool(command.sudo), name
        if command.sudo:
            assert command.sudo[0].startswith("/"), name
            assert runs(command, ("sudo", "-n", *command.sudo)), name
    asked = commands.sudo_allows((commands.SSHD, "-T"))
    assert asked.arguments == ("env", "LC_ALL=C", "sudo", "-n", "-l", commands.SSHD, "-T")
    assert asked.sudo == ()


def test_commands_py_is_the_full_list():
    """SEC-01: no other code builds a command, or changes one with replace()."""
    source = Path(commands.__file__).parents[1]
    building = set()
    for path in source.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call):
                continue
            name = getattr(node.func, "id", getattr(node.func, "attr", ""))
            changed = name == "replace" and any("command" in ast.unparse(a) for a in node.args)
            if name == "ReadCommand" or changed:
                building.add(path.relative_to(source).as_posix())
    assert building == {"access/commands.py"}


@pytest.mark.parametrize("value", ["a b", "$(id)", "'; id #", "-rf"])
@pytest.mark.parametrize("search", LIBRARY_SEARCHES)
def test_values_are_never_parsed_as_code(value, search):
    """Paths and names reach the program as one plain argument.

    A root that is not absolute could be taken by find for an option, so it is refused.
    """
    command = search([f"/srv/{value}"])
    assert command.arguments[-1] == f"/srv/{value}"
    assert value not in command.arguments[7]
    with pytest.raises(ValueError):
        search([value])


@pytest.mark.parametrize("search", LIBRARY_SEARCHES)
def test_library_search_has_low_priority(search):
    """Every library search runs with nice and ionice, and has a time limit."""
    command = search(["/srv"])
    assert command.arguments[:5] == ("nice", "-n", "19", "timeout", "300")
    assert "ionice -c 3 -p $$" in command.arguments[7]
    assert command.timeout_seconds > 300


@pytest.mark.parametrize("search", LIBRARY_SEARCHES)
def test_library_search_starts_no_language_tools(search):
    """pip, npm, python, node, ruby, gem, bundle, php, composer, dotnet, go, cargo, rustc, java, mvn,
    gradle and jar are never started, nor is a program that was found."""
    script = search(["/srv"]).arguments[7]
    tools = (
        r"pip3?|npm|npx|python3?|node|ruby|gem|bundler?|php|composer|dotnet|go|cargo|rustc"
        r"|java|mvn|gradle|jar|\"?\$file\"?"
    )
    starts = re.compile(rf"(^|[;|&(]|\bthen|\bdo|\$\()\s*({tools})\b", re.MULTILINE)
    assert not starts.search(script)


@pytest.mark.parametrize(
    "search, read",
    [
        (commands.find_python_packages, False),
        (commands.find_npm_packages, True),
        (commands.find_ruby_packages, False),
        (commands.find_php_packages, True),
        (commands.find_dotnet_packages, True),
        (commands.find_programs, True),
    ],
)
def test_library_search_reads_files_only_in_part(search, read):
    """Searches that read files read at most 1 MiB of each; the others read names only (CHK-06).

    The Python search reads the first line of INSTALLER, and the Ruby search only asks whether a
    gem's .gem file is in the cache. The Java search reads pom.properties inside archives, at most
    64 KiB of each (test_java_search_lists_archives_and_reads_only_pom_properties).
    """
    script = search(["/srv"]).arguments[7]
    assert ("head -c 1048576" in script) is read
    assert "cat " not in script


def test_java_search_lists_archives_and_reads_only_pom_properties():
    """unzip only lists an archive (-l) or prints entries to stdout (-p), never unpacks it, and
    reads at most 64 KiB of a pom.properties (VUL-03, decided 2026-12-22). Of a jar inside, grep
    keeps only the names of pom.properties. Names from the archive reach unzip only after they
    matched pom.properties of plain names, or if they hold nothing unzip reads as an option or a
    pattern, and the archive only as the file the search opened once, never by its path (SEC-03).
    """
    script = commands.find_java_packages(["/srv"]).arguments[7]
    # Every place unzip runs: with an option. `command -v unzip` only looks it up.
    runs = re.findall(r"\bunzip -[^;|\n]*", script)
    assert runs == [
        "unzip -l /dev/fd/3 </dev/null 2>/dev/null",
        'unzip -p /dev/fd/3 "${line#pom }" </dev/null 2>/dev/null',
        'unzip -p /dev/fd/3 "$inner" </dev/null 2>/dev/null ',
    ]
    assert 'case "$inner" in -*|*[][*?\\\\]*) continue ;; esac' in script
    own = r"META-INF/maven/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/pom\.properties"
    limited = rf"ulimit -v {commands.JAVA_GREP_MEMORY}\s+LC_ALL=C grep -a -o -E '{re.escape(own)}'"
    assert re.search(limited, script)
    assert '3<"$file"' in script
    assert f"head -c {commands.JAVA_PROPERTIES_BYTES} " in script
    assert commands.JAVA_PROPERTIES_BYTES == 65_536
    assert "[A-Za-z0-9._-]+\\/[A-Za-z0-9._-]+\\/pom\\.properties$/" in script
    for place in commands.JAVA_DISTRIBUTION_PLACES:
        assert f"{place}*" in script


@pytest.mark.parametrize("search", LIBRARY_SEARCHES)
def test_library_search_skips_network_drives(search):
    """By their file system, read from /proc/mounts, without searching them (VUL-03)."""
    script = search(["/srv"]).arguments[7]
    assert "/proc/mounts" in script
    assert "-xdev" in script
    assert "nfs" in script and "cifs" in script


@pytest.mark.parametrize("value", ["a b", "$(id)", "'; id #", "-rf"])
def test_file_and_service_names_are_one_plain_argument(value):
    """CHK-06: the catalog's path or service name is never read as code or as an option."""
    assert commands.file_status(f"/srv/{value}").arguments[-1] == f"/srv/{value}"
    assert commands.file_status("/srv/x").arguments[-2] == "--"
    # As root, the sudo rule names the path, so only a plain one can be read (SRV-05).
    if commands.SUDO_PATH.fullmatch(f"/srv/{value}"):
        assert commands.root_file_status(f"/srv/{value}").arguments[-2:] == ("--", f"/srv/{value}")
    else:
        with pytest.raises(ValueError):
            commands.root_file_status(f"/srv/{value}")
    with pytest.raises(ValueError):
        commands.file_status(value)
    with pytest.raises(ValueError):
        commands.service_status(value)
    service = commands.service_status("nginx@site-a.service")
    assert service.arguments[-1] == "nginx@site-a.service"
    assert "nginx" not in service.arguments[2]


@pytest.mark.parametrize(
    "text",
    [
        "systemctl restart sshd",
        "systemctl stop nginx",
        "x; systemctl",
        "rc-service sshd restart",
        "rc-service sshd stop",
        "rc-service --exists",
    ],
)
def test_service_managers_may_only_be_asked_for_a_state(text):
    """SEC-01: the guard above still catches a service manager told to change something."""
    assert WRITES.search(text)
    for allowed in (
        'systemctl show -p LoadState -- "$1"',
        "systemctl list-units --type=service",
        'rc-service "$1" status ;',
    ):
        assert not WRITES.search(allowed)


@pytest.mark.parametrize(
    "name",
    [
        "",
        "tcp_sack",
        "net/ipv4/tcp_sack",
        "net..tcp_sack",
        "../etc/passwd",
        "a.../b",
        "-a.b",
        "a.b c",
    ],
)
def test_a_kernel_setting_cannot_name_another_file(name):
    """SEC-01, CHK-06: only what sysctl could name is read, and only under /proc/sys."""
    with pytest.raises(ValueError):
        commands.kernel_setting(name)
    path = commands.kernel_setting("net.ipv4.tcp_sack").arguments[-1]
    assert path == "/proc/sys/net/ipv4/tcp_sack"
