import subprocess
from uuid import uuid4

from agent.remediation.container_run import ContainerRun

# Limits of one test container. It reaches the distribution's repositories, so it has a network.
_LIMITS = ("--memory", "1g", "--pids-limit", "512", "--security-opt", "no-new-privileges")


class ContainerRuntime:
    """Runs a command in a new, throwaway container of an image, with docker or podman (#60).

    It runs on the agent's own host and never on a server (SEC-01). The command is a list of
    arguments: nothing passes through a shell of this host, and values reach the command only as
    arguments (SEC-06).

    Raises OSError when the runtime cannot be started, and TimeoutError when the command takes
    longer than `timeout` seconds.
    """

    def __init__(self, executable: str, timeout: float = 600) -> None:
        self.executable = executable
        self.timeout = timeout

    def run(self, image: str, command: list[str]) -> ContainerRun:
        name = f"vuln-agent-test-{uuid4().hex}"
        argv = [self.executable, "run", "--rm", "--name", name, "--workdir", "/tmp", *_LIMITS]
        try:
            done = subprocess.run(  # A list of arguments: no shell.
                [*argv, image, *command],
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            # Stopping the client leaves the container running: remove it by its name.
            subprocess.run(
                [self.executable, "rm", "--force", name], capture_output=True, check=False
            )
            raise TimeoutError(f"The test container ran longer than {self.timeout:g}s") from None
        return ContainerRun(done.returncode, done.stdout, done.stderr)
