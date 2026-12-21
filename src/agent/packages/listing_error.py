from agent.access import CommandResult
from agent.results import Unknown, UnknownError, UnknownReason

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


def empty_listing(label: str, program: str) -> UnknownError:
    """Why a listing that names no package says nothing, whatever its exit code (CHK-04).

    A server with a package manager has packages. Without any, nothing would be matched, and the
    server would pass for one without vulnerabilities.
    """
    return UnknownError(label, UnknownReason.COLLECTION_FAILED, f"{program} listed no packages")


def unreadable_entries(label: str, program: str, count: int) -> tuple[Unknown, ...]:
    """The unknown for the entries of a listing that name no package and version, if any (CHK-04).

    Only their number is kept: they are text from the server.
    """
    if not count:
        return ()
    detail = f"{count} entries of {program} could not be read"
    return (Unknown(label, UnknownReason.INCOMPLETE, detail),)
