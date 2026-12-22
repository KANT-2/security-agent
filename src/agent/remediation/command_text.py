import re
import unicodedata

from agent.remediation.remediation_error import RemediationError

LONGEST = 10_000
# Categories no screen shows: controls, formatting such as text direction, half pairs, private
# and unassigned characters, and separators other than a space.
_HIDDEN = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
# Letters and marks that are drawn as nothing, or as a gap.
_BLANK = frozenset("\u034f\u115f\u1160\u17b4\u17b5\u2800\u3164\uffa0")
_GAP = re.compile(r"[ \t]{8,}(?=\S)")


def check_command(command: str) -> None:
    """Raise RemediationError for a command an administrator could not see whole (REM-01).

    What is approved is what runs, so every character has to show. Tabs and line breaks are kept:
    scripts use them, and the page shows them.
    """
    if not command.strip():
        raise RemediationError("The command is empty", code="command_invalid")
    if len(command) > LONGEST:
        raise RemediationError(f"A command is up to {LONGEST} characters", code="command_invalid")
    for character in command:
        if character in "\n\t":
            continue
        category = unicodedata.category(character)
        blank = character in _BLANK or 0xFE00 <= ord(character) <= 0xFE0F
        blank = blank or 0xE0100 <= ord(character) <= 0xE01EF
        if category in _HIDDEN or blank or (category == "Zs" and character != " "):
            raise RemediationError(
                f"The command holds a character that does not show (U+{ord(character):04X})",
                code="command_invalid",
            )


def unusual_characters(command: str) -> list[str]:
    """The characters outside ASCII, which may look the same as an ASCII one, each once."""
    return [
        f"{c} (U+{ord(c):04X} {unicodedata.name(c, 'no name')})"
        for c in dict.fromkeys(command)
        if not c.isascii()
    ]


def has_long_gap(command: str) -> bool:
    """Whether text follows a long run of blanks, which could push it out of sight."""
    return _GAP.search(command) is not None
