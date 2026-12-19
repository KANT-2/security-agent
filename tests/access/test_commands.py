import inspect
import re

import pytest

from agent.access import ReadCommand, commands

LIBRARY_SEARCHES = [commands.find_python_packages, commands.find_npm_packages]

# Every command, with the program it starts, reviewed to only read. None: not written yet.
REVIEWED = {
    "os_release": "sh",
    "list_dpkg_packages": "dpkg-query",
    "list_apt_origins": "sh",
    "list_rpm_packages": "rpm",
    "list_apk_packages": "grep",
    "list_unmanaged_software": "sh",
    "find_python_packages": "nice",
    "find_npm_packages": "nice",
    "server_state": "sh",
    "login_sessions": "sh",
    "root_helper_version": "sudo",
    "sshd_logins": "sudo",
    "root_file_status": "sudo",
    "read_root_file": "sudo",
    "file_status": None,
    "read_file": None,
    "service_status": None,
}

# Programs and shell words that change something. The scripts' own redirections to /dev/null are
# taken out first.
WRITES = re.compile(
    r"(^|[\s;|&(])(rm|mv|cp|dd|tee|chmod|chown|touch|mkdir|ln|install|kill|apt-get|yum|dnf|"
    r"zypper|apk add|systemctl|reboot|shutdown|sed -i)\b|>>?\s*[^&\s=]"
)


def built(name):
    function = getattr(commands, name)
    arguments = ["/srv"] if inspect.signature(function).parameters else []
    if name in ("find_python_packages", "find_npm_packages"):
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
        assert not WRITES.search(text), name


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
    """Both library searches run with nice and ionice, and have a time limit."""
    command = search(["/srv"])
    assert command.arguments[:5] == ("nice", "-n", "19", "timeout", "300")
    assert "ionice -c 3 -p $$" in command.arguments[7]
    assert command.timeout_seconds > 300


@pytest.mark.parametrize("search", LIBRARY_SEARCHES)
def test_library_search_starts_no_language_tools(search):
    """pip, npm, python and node are never started."""
    script = search(["/srv"]).arguments[7]
    starts = re.compile(
        r"(^|[;|&(]|\bthen|\bdo|\$\()\s*(pip3?|npm|npx|python3?|node)\b", re.MULTILINE
    )
    assert not starts.search(script)


@pytest.mark.parametrize("search", LIBRARY_SEARCHES)
def test_library_search_skips_network_drives(search):
    """By their file system, read from /proc/mounts, without searching them (VUL-03)."""
    script = search(["/srv"]).arguments[7]
    assert "/proc/mounts" in script
    assert "-xdev" in script
    assert "nfs" in script and "cifs" in script
