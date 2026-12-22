import pytest

from agent.remediation import RemediationError, check_command, has_long_gap, unusual_characters


@pytest.mark.parametrize(
    "command",
    ["apt-get install -y openssl", "if true; then\n\techo 'a'\nfi", "echo 한글", "echo é"],
)
def test_commands_that_show_whole_are_taken(command):
    check_command(command)


@pytest.mark.parametrize(
    "command",
    [
        "",
        " \n\t",
        "x" * 10_001,
        "ls\r\x1b[2Krm -rf /srv",
        "ls\x00",
        "ls \u202e hidden",
        "ls\u200b",
        "ls\u2028rm x",
        "ls\u00a0-l",
        "ls \u3164",
        "ls \ufe0f",
        "ls \ud800",
        "ls \ue000",
    ],
)
def test_commands_with_a_part_that_does_not_show_are_refused(command):
    """REM-01: what the administrator sees is what runs."""
    with pytest.raises(RemediationError) as refused:
        check_command(command)
    assert refused.value.code == "command_invalid"


def test_lookalikes_and_gaps_are_pointed_out():
    assert unusual_characters("cat /еtc /еtc") == ["е (U+0435 CYRILLIC SMALL LETTER IE)"]
    assert unusual_characters("cat /etc") == []
    assert has_long_gap("ls" + " " * 40 + "; rm x")
    assert not has_long_gap("ls\n    -l   ")
