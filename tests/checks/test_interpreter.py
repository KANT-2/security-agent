"""CHK-03: how the interpreter is run. Small scripts stand in for it, so Lean is not needed."""

import os
import sys
import time

import pytest

from agent.checks import CheckError, Interpreter
from agent.checks.interpreter import ENVIRONMENT

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="The stand-ins are Unix scripts")


@pytest.fixture
def program(tmp_path):
    """Make an executable of Python code. `-I -S` keeps it from reading anything but itself."""

    def make(code: str) -> Interpreter:
        path = tmp_path / "program"
        path.write_text(f"#!{sys.executable} -IS\nimport json, os, sys\n{code}\n")
        path.chmod(0o700)
        return Interpreter(path, timeout=10)

    return make


def test_one_request_in_and_one_answer_out(program):
    echo = program("print(json.dumps({'got': json.load(sys.stdin)}))")
    assert echo.ask({"source": "한글", "facts": {"a": (1, 2)}}) == {
        "got": {"source": "한글", "facts": {"a": [1, 2]}}
    }


def test_the_program_gets_nothing_of_the_agents(program, monkeypatch, tmp_path):
    """The agent's host holds SSH keys, the database's address and model keys."""
    monkeypatch.setenv("DATABASE_URL", "postgresql://secret")
    inherited = os.open(tmp_path, os.O_RDONLY)
    os.set_inheritable(inherited, True)
    look = program(
        "sys.stdin.read()\n"
        "opened = []\n"
        "for number in range(3, 256):\n"
        "    try: os.fstat(number); opened.append(number)\n"
        "    except OSError: pass\n"
        "print(json.dumps({'names': [n for n in os.environ if n != 'LC_CTYPE'],\n"
        "                  'opened': opened, 'here': os.listdir(), 'cwd': os.getcwd()}))"
    )
    try:
        seen = look.ask({})
    finally:
        os.close(inherited)
    assert (seen["names"], seen["opened"], seen["here"]) == (list(ENVIRONMENT), [], [])
    assert not os.path.exists(seen["cwd"])  # Removed once it answered.


@pytest.mark.skipif(sys.platform != "linux", reason="Only Linux limits a running process")
def test_the_program_is_limited_before_it_gets_its_input(program):
    limits = program(
        "sys.stdin.read()\nimport resource as r\n"
        "print(json.dumps({'all': [r.getrlimit(k)[1] for k in\n"
        "      (r.RLIMIT_CPU, r.RLIMIT_AS, r.RLIMIT_FSIZE, r.RLIMIT_CORE)]}))"
    )
    assert limits.ask({}) == {"all": [10, 512 * 1024**2, 0, 0]}


@pytest.mark.skipif(sys.platform != "linux", reason="Only Linux limits a running process")
def test_a_program_that_takes_too_much_memory_gives_no_answer(program):
    greedy = program("sys.stdin.read()\nheld = bytearray(600 * 1024**2)\nprint('{}')")
    with pytest.raises(CheckError, match="gave no answer"):
        greedy.ask({})


def test_a_program_that_does_not_end_is_stopped(program):
    stuck = program("import time\ntime.sleep(60)")
    stuck.timeout = 0.5
    started = time.monotonic()
    with pytest.raises(CheckError, match="gave no answer"):
        stuck.ask({"source": "x" * 1_000_000})
    assert time.monotonic() - started < 10


@pytest.mark.parametrize(
    "code",
    [
        "sys.exit(2)",
        "print('{}'); sys.exit(1)",
        "print('hunter2')",
        "print('[1]')",
        "sys.stdout.write('{\"a\": \"' + 'hunter2' * 1_000_000 + '\"}')",
        "sys.stderr.write('hunter2'); os.abort()",
    ],
)
def test_no_answer_is_an_error_that_quotes_nothing(program, code):
    """SEC-04: what the program wrote may hold a server's values."""
    with pytest.raises(CheckError) as error:
        program(code).ask({})
    assert str(error.value) == "The check interpreter gave no answer"


def test_missing_or_broken_program_is_a_check_error(tmp_path):
    missing = Interpreter(tmp_path / "none")
    assert not missing.built
    with pytest.raises(CheckError, match="not built: run `lake build`"):
        missing.ask({})
    (tmp_path / "text").write_text("not a program")
    with pytest.raises(CheckError, match="could not run: Permission denied"):
        Interpreter(tmp_path / "text").ask({})


def test_request_that_is_too_large_is_not_sent(program):
    with pytest.raises(CheckError, match="too large together"):
        program("print('{}')").ask({"facts": {"a": ["x" * 4096] * 1100}})


def test_text_that_cannot_be_sent_is_refused(program):
    with pytest.raises(CheckError, match="characters that are not text"):
        program("print(json.dumps({}))").ask({"source": "\ud800"})
