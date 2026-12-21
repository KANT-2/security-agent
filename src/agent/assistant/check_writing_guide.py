"""What the model is told about the check language (AGT-01, CHK-03).

It goes into the system prompt of everything that has the write_check tool, so it is there however
long a conversation gets. The language itself is designed in docs/design/check-language.md.
"""

# A check of each common kind: what it finds, its source, and the facts of a vulnerable and a safe
# example. The tests run them with the real interpreter over the first fact catalog.
SAMPLE_CHECKS = (
    (
        "a setting",
        """\
// Root can log in over SSH with a password.
fact("sshd.permit_root_login") == "yes" && fact("sshd.password_authentication")""",
        '{"sshd.permit_root_login": "yes", "sshd.password_authentication": true}',
        '{"sshd.permit_root_login": "no", "sshd.password_authentication": true}',
    ),
    (
        "a file's owner and mode",
        """\
// The password hashes belong to another user than root, or allow more than 0640.
fact("etc.shadow.owner") != "root" || fact("etc.shadow.mode").hasAnyBit(0o7137)""",
        '{"etc.shadow.owner": "root", "etc.shadow.mode": 420}',
        '{"etc.shadow.owner": "root", "etc.shadow.mode": 416}',
    ),
    (
        "one of several services",
        """\
// A service that sends passwords in the clear answers.
let telnet = fact("telnet.port_open");
let ftp = fact("ftp.port_open");
telnet || ftp""",
        '{"telnet.port_open": true, "ftp.port_open": false}',
        '{"telnet.port_open": false, "ftp.port_open": false}',
    ),
)

_SAMPLES = "\n\n".join(
    f'{number}. {kind}:\n{source}\nvulnerable_example: {{"facts": {vulnerable}}}\n'
    f'safe_example: {{"facts": {safe}}}'
    for number, (kind, source, vulnerable, safe) in enumerate(SAMPLE_CHECKS, start=1)
)

CHECK_WRITING_GUIDE = f"""\
The check language, for write_check:
A check is one condition over the facts of a server. When it is true the server is vulnerable, and
when it is false the server is ok. It looks like C but has no if, return, functions, loops,
arithmetic, regular expressions or search within text.

- fact("name") reads a fact. Write a name exactly as list_facts gives it, in double quotes. A
  boolean fact is a condition by itself.
- Join conditions with &&, || and !, and group them with parentheses.
- Compare a fact with written values on the right: ==, !=, or in ["a", "b"], and for numbers also
  <, <=, >, >=. Two facts cannot be compared. Text matches only as a whole, in the same case. A
  choice compares only with its listed choices. "None of these" is !(fact("name") in ["a", "b"]).
- A service's running fact says that it runs on the server, and a port_open fact that the port
  answers from outside it. Read the one the request is about.
- A mode is permission bits, not a size: 0o604 is less than 0o640 and still lets everyone read.
  Test the bits that must be off with .hasAnyBit, which is true if any of them is on. "At most
  0640" is .hasAnyBit(0o7137), all the bits that 0640 leaves out. In a check that reads a mode,
  write numbers in octal: 0o640, never 640.
- When "many" is true, a fact is a list: fact("name").any(x => x == "a") or .all(x => x != "a").
  One cannot be inside another.
- let name = ...; before the condition names a part of it. // starts a comment. Begin with one
  that says what the check finds: an administrator reads the source before approving it.
- Write nothing for facts that could not be read: the verdict becomes unknown by itself where they
  matter. A file that is absent has no owner or mode, so join its exists fact with && if there is
  one.
- Versions cannot be compared, and packages cannot be read. Vulnerability matching does that:
  give the ids in advisories, and check only the settings here.

The examples are JSON, so a mode is a decimal number there: 420 for 0o644, 416 for 0o640. Give
both examples every fact the check reads, and make them differ only in what makes it unsafe.

{_SAMPLES}

When no fact tells what the check needs, do not write one that only looks similar. Say what is
missing and propose the fact.
"""
