"""Settings read from environment variables."""

import os
import re
from datetime import date
from pathlib import Path

# A Postgres role name that needs no quoting, so it can be put in GRANT statements as it is.
ROLE_NAME = re.compile(r"[a-z_][a-z0-9_]{0,62}")


def first_missing(*names: str) -> str | None:
    """Name of the first unset or empty environment variable, or None if all are set."""
    return next((name for name in names if not os.getenv(name)), None)


def data_dir() -> Path:
    """The directory for everything the agent stores. Created if it does not exist."""
    path = Path(os.getenv("VULN_AGENT_DATA_DIR", ""))
    # Timers start commands elsewhere, where a relative path would point to different data.
    if not path.is_absolute():
        raise ValueError("Set VULN_AGENT_DATA_DIR to the absolute path of a directory")
    try:
        # It holds vulnerability data, so other accounts must not be able to read it.
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as error:
        raise ValueError(f"Could not create VULN_AGENT_DATA_DIR: {error.strerror}") from error
    return path


def database_url() -> str:
    """How the agent and the web server connect to Postgres, as the app role.

    It may hold a password, so it never goes into messages or logs.
    """
    return _required("DATABASE_URL", "the connection string of the agent's database role")


def database_owner_url() -> str:
    """How migrations connect: as the role that owns the tables."""
    return _required("DATABASE_OWNER_URL", "the connection string of the role owning the tables")


def database_app_role() -> str:
    """The role of DATABASE_URL, which migrations grant table privileges to."""
    role = os.getenv("DATABASE_APP_ROLE") or "vuln_agent_app"
    if not ROLE_NAME.fullmatch(role):
        raise ValueError("DATABASE_APP_ROLE must be lowercase letters, digits and underscores")
    return role


def task_model() -> str | None:
    """The model for automatic tasks (#78), as '<provider>:<model ID>', or None if unset.

    Without one, tasks call no model. It is never chosen for the administrator (MDL-01).
    """
    return os.getenv("VULN_AGENT_TASK_MODEL") or None


def task_timeout() -> float | None:
    """Seconds a task's model call may take, or None to keep the provider's own timeout."""
    value = os.getenv("VULN_AGENT_TASK_TIMEOUT", "")
    if not value:
        return None
    try:
        seconds = float(value)
    except ValueError:
        raise ValueError("VULN_AGENT_TASK_TIMEOUT must be a number of seconds") from None
    if not seconds > 0:
        raise ValueError("VULN_AGENT_TASK_TIMEOUT must be more than 0 seconds")
    return seconds


def new_since() -> date:
    """The date after which a published vulnerability is new, from VULN_AGENT_NEW_SINCE (AGT-05).

    `vuln-agent classify` asks the model about vulnerabilities that OSV says were published
    after it, and those in CISA's KEV list (2026-12-20). There is no default: without it the
    command does not run.
    """
    value = os.getenv("VULN_AGENT_NEW_SINCE", "").strip()
    if not value:
        raise ValueError(
            "Set VULN_AGENT_NEW_SINCE to the date, as YYYY-MM-DD, after which published"
            " vulnerabilities are new and asked about"
        )
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise ValueError("VULN_AGENT_NEW_SINCE must be a date such as 2026-12-01") from None


def classify_limit() -> int:
    """How many vulnerabilities one run of `vuln-agent classify` asks the model about, 20 unless
    VULN_AGENT_CLASSIFY_LIMIT says otherwise (AGT-05). The rest wait for the next run, new ones
    before those only in KEV.
    """
    value = os.getenv("VULN_AGENT_CLASSIFY_LIMIT", "")
    if not value:
        return 20
    try:
        limit = int(value)
    except ValueError:
        raise ValueError("VULN_AGENT_CLASSIFY_LIMIT must be a whole number") from None
    if limit < 1:
        raise ValueError("VULN_AGENT_CLASSIFY_LIMIT must be at least 1")
    return limit


def scan_hours() -> float:
    """Hours between scheduled scans, 3 unless VULN_AGENT_SCAN_HOURS says otherwise (OPS-01)."""
    value = os.getenv("VULN_AGENT_SCAN_HOURS", "")
    if not value:
        return 3.0
    try:
        hours = float(value)
    except ValueError:
        raise ValueError("VULN_AGENT_SCAN_HOURS must be a number of hours") from None
    if not hours > 0:
        raise ValueError("VULN_AGENT_SCAN_HOURS must be more than 0 hours")
    return hours


def summary_tokens() -> int:
    """Tokens the summary of one scheduled scan's results may use, 20,000 unless
    VULN_AGENT_SUMMARY_TOKENS says otherwise (WEB-02). The call that goes over still finishes.
    """
    value = os.getenv("VULN_AGENT_SUMMARY_TOKENS", "")
    if not value:
        return 20_000
    try:
        tokens = int(value)
    except ValueError:
        raise ValueError("VULN_AGENT_SUMMARY_TOKENS must be a whole number of tokens") from None
    if tokens < 1:
        raise ValueError("VULN_AGENT_SUMMARY_TOKENS must be at least 1")
    return tokens


def scan_channels() -> list[str]:
    """The channels that tell the results of scheduled scans, from VULN_AGENT_SCAN_NOTIFY.

    Names separated by commas, such as `email,slack`. Empty: the results are only posted in the
    chat's main conversation (OPS-01, WEB-02).
    """
    value = os.getenv("VULN_AGENT_SCAN_NOTIFY", "")
    return [name.strip() for name in value.split(",") if name.strip()]


def production() -> bool:
    """Whether the web page needs signing in: true unless VULN_AGENT_PRODUCTION is false (WEB-01).

    False is for developing on this computer: nobody signs in, and the page stands for the first
    administrator. Left unset, the page needs signing in.
    """
    value = os.getenv("VULN_AGENT_PRODUCTION", "").strip().lower()
    if value in ("", "true"):
        return True
    if value == "false":
        return False
    raise ValueError("VULN_AGENT_PRODUCTION must be true or false")


def upgrade_test_runtime() -> str | None:
    """The container runtime that simulates upgrades (#60): docker or podman, or None if unset.

    Without one, upgrades are only told from their versions and their simulation is unknown.
    """
    runtime = os.getenv("VULN_AGENT_UPGRADE_TEST_RUNTIME") or None
    if runtime not in (None, "docker", "podman"):
        raise ValueError("VULN_AGENT_UPGRADE_TEST_RUNTIME must be docker or podman")
    return runtime


def _required(name: str, what: str) -> str:
    value = os.getenv(name, "")
    if not value:
        raise ValueError(f"Set {name} to {what}")
    return value
