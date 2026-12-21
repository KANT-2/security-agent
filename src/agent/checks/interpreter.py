import json
import subprocess
import tempfile
import threading
from collections.abc import Mapping
from contextlib import suppress
from pathlib import Path
from typing import Any

from agent.checks.check_error import CheckError

try:
    import resource
except ImportError:  # Windows, where the agent is only developed.
    resource = None

# Built from the Lean sources at the top of the repository, which hold the proofs (CHK-03).
EXECUTABLE = Path(__file__).resolve().parents[3] / "check-language/.lake/build/bin/check-language"

# The interpreter is proved to end. These bounds are for what the proofs do not cover: its JSON
# reader, Lean's runtime and the machine.
CPU_SECONDS = 10
MEMORY_BYTES = 512 * 1024**2
REQUEST_BYTES = 4 * 1024**2
ANSWER_BYTES = 1024**2

# The memory limit counts addresses, used or not. By default Lean's runtime reserves gigabytes it
# never uses: a large stack, and arenas for its allocator. These keep that down.
ENVIRONMENT = {
    "LEAN_NUM_THREADS": "1",
    "LEAN_STACK_SIZE_KB": "65536",
    "MIMALLOC_ARENA_RESERVE": "0",
}


class Interpreter:
    """Runs the check language's interpreter, a program of its own, on the agent's own host.

    The host holds SSH keys, the database's address and model keys. So the program gets nothing of
    the agent's: none of its environment or open files, an empty directory, and one request on its
    standard input. It never runs on a server (SEC-01, SRV-03).
    """

    def __init__(self, executable: Path = EXECUTABLE, *, timeout: float = 30) -> None:
        self.executable = executable
        self.timeout = timeout

    @property
    def built(self) -> bool:
        return self.executable.is_file()

    def ask(self, request: Mapping[str, Any]) -> dict[str, Any]:
        """Send one request and return the answer. Raises CheckError if there is none.

        The error never says what the program wrote: that may quote a server's values (SEC-04).
        """
        if not self.built:
            raise CheckError(
                "The check interpreter is not built: run `lake build` in check-language"
            )
        try:
            sent = json.dumps(request, ensure_ascii=False).encode()
        except UnicodeEncodeError:
            raise CheckError("The check or a fact holds characters that are not text") from None
        if len(sent) > REQUEST_BYTES:
            raise CheckError("The facts this check reads are too large together")
        try:
            code, answer = self._run(sent)
        except OSError as error:
            reason = error.strerror or type(error).__name__
            raise CheckError(f"The check interpreter could not run: {reason}") from None
        if code != 0 or len(answer) > ANSWER_BYTES:
            raise CheckError("The check interpreter gave no answer")
        try:
            found = json.loads(answer)
        except ValueError:
            found = None
        if not isinstance(found, dict):
            raise CheckError("The check interpreter gave no answer")
        return found

    def _run(self, sent: bytes) -> tuple[int, bytes]:
        with tempfile.TemporaryDirectory(prefix="vuln-agent-check-") as empty:
            process = subprocess.Popen(
                [self.executable],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                cwd=empty,
                env=ENVIRONMENT,
            )
            timer = threading.Timer(self.timeout, process.kill)
            timer.start()
            try:
                # Leaving the block closes the pipes, which ends a program still waiting for input.
                with process:
                    _limit(process.pid)
                    # A program that ended early is told by its exit code.
                    with suppress(BrokenPipeError):
                        process.stdin.write(sent)
                        process.stdin.close()
                    answer = process.stdout.read(ANSWER_BYTES + 1)
                    if len(answer) > ANSWER_BYTES:
                        process.kill()
            finally:
                timer.cancel()
        return process.returncode, answer


def _limit(pid: int) -> None:
    """Bound what the program may use, before it gets its input. Only Linux can do this from here.

    Doing it between fork and exec instead is not safe in a process with threads, as the web
    server is.
    """
    if not hasattr(resource, "prlimit"):
        return
    limits = {
        resource.RLIMIT_CPU: CPU_SECONDS,
        resource.RLIMIT_AS: MEMORY_BYTES,
        resource.RLIMIT_FSIZE: 0,
        resource.RLIMIT_CORE: 0,
    }
    with suppress(ProcessLookupError):
        for kind, most in limits.items():
            resource.prlimit(pid, kind, (most, most))
