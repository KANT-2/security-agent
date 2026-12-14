def test_console(send, capsys):
    send("console")
    assert capsys.readouterr().out == "[알림] 새 취약점 1건\nweb1: CVE-2024-6387\n"
