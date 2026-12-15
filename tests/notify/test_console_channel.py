def test_console(send, capsys):
    send("console")
    assert capsys.readouterr().out == "[Notification] 1 new vulnerability\nweb1: CVE-2024-6387\n"
