from agent.access import CommandResult
from agent.results import UnknownError, UnknownReason

# How a program says the scan account may not read a file, with LC_ALL=C.
DENIED = "Permission denied"


def listing_error(label: str, program: str, result: CommandResult) -> UnknownError:
    """Why a package listing that exited with an error says nothing (CHK-04).

    A program the scan account may not let read the package database is PERMISSION_DENIED;
    anything else is COLLECTION_FAILED. Only the program's name and exit code are kept: its
    messages are text from the server.
    """
    if DENIED in result.stderr:
        return UnknownError(
            label,
            UnknownReason.PERMISSION_DENIED,
            f"{program} may not read the package database as the scan account",
        )
    return UnknownError(
        label, UnknownReason.COLLECTION_FAILED, f"{program} exited with {result.exit_code}"
    )
