"""What text from a server must be before it is kept, compared or shown (SEC-06).

Whoever has an account on a server can name files, and whoever runs it can write anything. Such
text could break a line of an alert in two, stop the database from saving, or take a comparison
minutes. These two functions are the one rule every part uses.
"""


def is_plain(text: str, longest: int) -> bool:
    """Whether the text is printable on one line and takes at most `longest` bytes in UTF-8.

    Control characters, line breaks, characters without a width and halves of a surrogate pair are
    not printable. Letters of any language, spaces and U+FFFD are.
    """
    return len(text) <= longest and text.isprintable() and len(text.encode()) <= longest


def one_line(text: str, longest: int | None = None) -> str:
    """The text as one printable line, for alerts, reports and records.

    Each space of any kind becomes a plain one, and each other character that cannot be printed
    U+FFFD, so where something was stays visible. Text over `longest` characters is cut, and ends
    with an ellipsis. Text that is one printable line already comes back unchanged.
    """
    if longest is not None and len(text) > longest:
        text = f"{text[: longest - 1]}…"
    if text.isprintable():
        return text
    return "".join(
        character if character.isprintable() else " " if character.isspace() else "\ufffd"
        for character in text
    )
