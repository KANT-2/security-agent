from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import psycopg
import pytest

from agent.checks import (
    Activation,
    ActivationState,
    Author,
    Check,
    CheckError,
    CheckExample,
    CheckStore,
    CheckTrial,
)
from agent.packages import Inventory, Package
from agent.results import CheckResult, Status, Unknown, UnknownReason
from agent.servers import Server, ServerStore
from agent.snapshots import Snapshot
from agent.users import UserStore

ACTIVE = ActivationState.ACTIVE
COLLECTED_AT = datetime(2026, 12, 21, 5, 6, tzinfo=UTC)
EXAMPLES = (
    CheckExample(
        Status.VULNERABLE,
        Snapshot(
            "example",
            datetime.now(UTC),
            inventory=Inventory((Package("Debian:12", "openssh-server", "1:9.2p1-2"),)),
            facts={"sshd.port": 22, "sshd.ciphers": ("aes128-ctr", "chacha20")},
        ),
    ),
)


def _server(name):
    return Server(name, f"{name}.internal", "scan", Path("/keys/scan"), "ssh-ed25519 AAAA")


@pytest.fixture
def servers(database, empty_database):
    store = ServerStore(database)
    for name in ("db1", "web1"):
        store.add(_server(name))
    return store


@pytest.fixture
def store(database, servers):
    return CheckStore(database)


def _save(store, name="ports", author=Author.MODEL, source="v"):
    """Save a version. One by the model is tried on a server too, so that it can be activated."""
    saved = store.save(Check(name, source, author), EXAMPLES if author is Author.MODEL else ())
    if author is Author.MODEL:
        store.save_trial(_trial(saved))
    return saved


def _trial(check, server="db1", status=Status.OK, unknown=None, **fields):
    result = CheckResult(server, check.name, status, "", unknown, check.version)
    return CheckTrial(result, collected_at=COLLECTED_AT, **fields)


def _active(store, server):
    return [(c.name, c.version) for c in store.active_for(server)]


def test_active_version_of_one_check_on_one_server(store):
    """AGT-04: a draft is never it, though it is newer."""
    _save(store, source="one")
    store.activate("ports", 1, "web1")
    _save(store, source="two")
    assert store.active("ports", "web1") == store.get("ports", 1)
    for name, server in (("ports", "db1"), ("nope", "web1")):
        with pytest.raises(CheckError, match=f"No version of {name} is active on {server}"):
            store.active(name, server)


def test_saving_the_same_name_adds_a_version(database, store):
    """The earlier version, and its activation, stay as they were."""
    first = _save(store, source="one")
    store.activate("ports", 1, "web1")
    second = _save(store, source="two")
    assert (first.version, second.version) == (1, 2)
    reopened = CheckStore(database)
    assert reopened.get("ports", 1) == first
    assert reopened.get("ports") == second
    assert reopened.activation("ports", 1) == Activation(ACTIVE, ("web1",))
    assert reopened.activation("ports", 2) == Activation()
    assert reopened.all() == [first, second]
    [example] = reopened.examples("ports", 1)
    assert example == EXAMPLES[0]


def test_name_of_another_author_is_refused(store):
    """The model cannot save a version of a check an administrator wrote."""
    _save(store, author=Author.ADMIN)
    with pytest.raises(CheckError, match="another author"):
        _save(store)
    with pytest.raises(CheckError, match="needs examples"):
        store.save(Check("other", "v", Author.MODEL))
    assert [c.name for c in store.all()] == ["ports"]


def test_drafts_and_dismissed_versions_are_never_active(store):
    """active_for leaves them out on every server."""
    _save(store, "draft")
    _save(store, "dismissed")
    store.activate("dismissed", 1)
    store.dismiss("dismissed", 1)
    assert store.activation("dismissed", 1) == Activation(ActivationState.DISMISSED)
    assert _active(store, "web1") == _active(store, "db1") == []


def test_version_applied_to_one_server_is_active_only_there(store):
    """Applying to web1 leaves db1 without it."""
    _save(store)
    store.activate("ports", 1, "web1")
    assert (_active(store, "web1"), _active(store, "db1")) == ([("ports", 1)], [])
    with pytest.raises(CheckError, match="No server is registered"):
        store.activate("ports", 1, "app1")


def test_version_applied_to_all_servers_is_active_everywhere(store, servers):
    """Every registered server gets it, and a server registered later does not (SRV-04)."""
    _save(store)
    store.activate("ports", 1)
    servers.add(_server("app1"))
    assert _active(store, "web1") == _active(store, "db1") == [("ports", 1)]
    assert _active(store, "app1") == []
    assert store.activation("ports", 1) == Activation(ACTIVE, ("db1", "web1"))
    # It is offered for the new server instead.
    assert [(c.name, c.version) for c in store.activated_on_all_servers()] == [("ports", 1)]
    store.activate("ports", 1, "app1")
    assert _active(store, "app1") == [("ports", 1)]
    store.deactivate("ports", 1)
    assert store.activated_on_all_servers() == []
    assert store.activation("ports", 1) == Activation()


def test_version_narrowed_to_one_server_is_not_offered_for_new_servers(store):
    """Only a version still applied to all servers since it was last chosen so is offered."""
    _save(store)
    store.activate("ports", 1)
    store.deactivate("ports", 1, "web1")
    assert [(c.name, c.version) for c in store.activated_on_all_servers()] == [("ports", 1)]
    store.deactivate("ports", 1, "db1")
    store.activate("ports", 1, "web1")
    assert store.activated_on_all_servers() == []
    store.activate("ports", 1)
    store.dismiss("ports", 1)
    assert store.activated_on_all_servers() == []


def test_new_version_waits_for_its_own_activation(store):
    """Until it is activated, the earlier active version keeps being used."""
    _save(store)
    store.activate("ports", 1)
    _save(store)
    assert _active(store, "web1") == [("ports", 1)]
    store.activate("ports", 2, "web1")
    assert (_active(store, "web1"), _active(store, "db1")) == ([("ports", 2)], [("ports", 1)])


def test_checks_by_administrators_apply_everywhere(store, servers):
    """Without activation, on servers registered later too, and only their newest version."""
    _save(store, "admin_check", Author.ADMIN)
    _save(store, "admin_check", Author.ADMIN)
    servers.add(_server("app1"))
    assert _active(store, "app1") == [("admin_check", 2)]
    assert store.activation("admin_check", 1) == Activation(ACTIVE, ("app1", "db1", "web1"))
    with pytest.raises(CheckError, match="without activation"):
        store.activate("admin_check", 2)


def test_deactivating_the_last_server_leaves_a_draft(store):
    _save(store)
    store.activate("ports", 1, "web1")
    with pytest.raises(CheckError, match="not active on that server"):
        store.deactivate("ports", 1, "db1")
    store.deactivate("ports", 1, "web1")
    assert store.activation("ports", 1) == Activation()


def test_unregistered_server_loses_its_activations(store, servers):
    """forget_server removes activations limited to that server, not the others."""
    _save(store, "one")
    _save(store, "both")
    store.activate("one", 1, "web1")
    store.activate("both", 1)
    store.forget_server("web1")
    servers.remove("web1")
    servers.add(_server("web1"))
    assert _active(store, "web1") == []
    assert _active(store, "db1") == [("both", 1)]
    assert store.activation("one", 1) == Activation()


def test_server_registered_again_does_not_inherit_activations(store, servers):
    """Even an activation left behind, as when it lands while the server is unregistered."""
    _save(store)
    store.activate("ports", 1, "web1")
    servers.remove("web1")
    servers.add(_server("web1"))
    assert _active(store, "web1") == []
    assert store.activation("ports", 1).servers == ()


def test_changes_are_recorded_with_who_made_them(database, store):
    admin = UserStore(database).create_admin("admin").id
    _save(store)
    store.activate("ports", 1, actor=admin)
    store.deactivate("ports", 1, "web1", actor=admin)
    store.dismiss("ports", 1, actor=admin)
    with database.transaction() as connection:
        events = connection.execute(
            "SELECT action, server, actor_id FROM check_activation_events ORDER BY id"
        ).fetchall()
    assert events == [
        ("activate_all", "db1", admin),
        ("activate_all", "web1", admin),
        ("deactivate", "web1", admin),
        ("dismiss", None, admin),
    ]


def test_unknown_versions_are_refused(store):
    for call in (
        lambda: store.get("nope"),
        lambda: store.examples("nope", 1),
        lambda: store.activation("nope", 1),
        lambda: store.activate("nope", 1),
        lambda: store.dismiss("nope", 1),
        lambda: store.trials("nope", 1),
        lambda: store.needs_trial("nope", 1),
        lambda: store.save_trial(_trial(Check("nope", "v", Author.MODEL, 1))),
    ):
        with pytest.raises(CheckError, match="No such version"):
            call()


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE checks SET source = 'changed'",
        "DELETE FROM checks",
        "UPDATE check_examples SET expected = 'ok'",
        "DELETE FROM check_activation_events",
        "UPDATE check_trials SET status = 'ok'",
        "DELETE FROM check_trials",
        "DELETE FROM check_activations",
        "UPDATE check_activations SET version = 2",
        "UPDATE check_activations SET name = 'other'",
        "UPDATE check_activation_servers SET server = 'app1'",
        "UPDATE check_activation_servers SET version = 2",
    ],
)
def test_versions_and_history_cannot_be_rewritten(database, store, statement):
    _save(store)
    store.activate("ports", 1)
    with pytest.raises(psycopg.errors.InsufficientPrivilege), database.transaction() as c:
        c.execute(statement)


@pytest.mark.parametrize(
    "name",
    [
        "",
        "-ports",
        "ports 2",
        "ports/2",
        "p\u043erts",
        "ports\n",
        "포트",
        "p" * 65,
        "already approved: ok",
    ],
)
def test_name_that_could_pass_for_something_else_is_refused(store, name):
    """The model chooses the name, and the administrator decides by it (SRV-04)."""
    with pytest.raises(CheckError, match="A check's name has"):
        _save(store, name=name)
    assert store.all() == []


@pytest.mark.parametrize("name", ["p", "telnet_open", "CVE-2026-0001.nginx", "p" * 64])
def test_usual_names_are_kept(store, name):
    assert _save(store, name=name).name == name


def test_version_is_compared_with_the_one_in_use_not_the_last_draft(store, servers):
    """A large change split over drafts would otherwise show only its last step (SRV-04)."""
    for source in ("one", "two", "three", "four"):
        _save(store, source=source)
    assert store.in_use_before("ports", 4) is None
    store.activate("ports", 1)
    store.activate("ports", 2, "db1")
    assert store.in_use_before("ports", 4) == store.get("ports", 2)
    assert store.in_use_before("ports", 2) == store.get("ports", 1)
    assert store.in_use_before("ports", 1) is None
    store.dismiss("ports", 2)
    assert store.in_use_before("ports", 4) == store.get("ports", 1)
    # One left from a server that is no longer registered is not in use.
    for name in ("db1", "web1"):
        servers.remove(name)
    assert store.in_use_before("ports", 4) is None


def test_version_is_recorded_with_the_user_who_had_it_written(database, store):
    user = UserStore(database).create_admin("admin").id
    store.save(Check("ports", "v", Author.MODEL), EXAMPLES, actor=user)
    _save(store)
    with database.transaction() as connection:
        rows = connection.execute("SELECT created_by FROM checks ORDER BY version").fetchall()
    assert rows == [(user,), (None,)]


def test_vulnerabilities_stay_with_the_version_that_names_them(store):
    """CHK-03: each way of reading a check has them, each once and in order."""
    model = Check("grace", "v1", Author.MODEL, advisories=("CVE-2", "CVE-1", "CVE-2"))
    saved = store.save(model, EXAMPLES)
    store.save_trial(_trial(saved))
    store.activate("grace", 1)
    store.save(Check("grace", "v2", Author.MODEL), EXAMPLES)

    assert saved == Check("grace", "v1", Author.MODEL, 1, ("CVE-1", "CVE-2"))
    assert store.get("grace", 1) == store.in_use_before("grace", 2) == saved
    assert store.active_for("web1") == store.activated_on_all_servers() == [saved]
    assert store.all() == [saved, store.get("grace")]
    assert store.get("grace").advisories == ()


@pytest.mark.parametrize(
    "advisories",
    [("",), ("CVE-2024-6387 or any",), ("CVE-2024-6387\n",), ("\u0421VE-1",), ("C" * 65,)],
)
def test_what_is_not_the_id_of_a_vulnerability_is_refused(store, advisories):
    with pytest.raises(CheckError, match="named by its id"):
        store.save(Check("grace", "v", Author.ADMIN, advisories=advisories))
    assert store.all() == []


def test_a_check_names_as_many_vulnerabilities_as_a_person_can_read(store):
    ids = tuple(f"CVE-2024-{number}" for number in range(51))
    assert len(store.save(Check("a", "v", Author.ADMIN, advisories=ids[1:])).advisories) == 50
    with pytest.raises(CheckError, match="at most 50"):
        store.save(Check("a", "v", Author.ADMIN, advisories=ids))


def test_draft_nobody_saw_the_verdict_of_is_not_activated(store):
    """SRV-04: on one server or all, and after a dismissal. Each version needs its own."""
    first = store.save(Check("ports", "one", Author.MODEL), EXAMPLES)
    store.dismiss("ports", 1)
    for server in (None, "web1"):
        with pytest.raises(CheckError, match="has seen its verdict") as refused:
            store.activate("ports", 1, server)
        assert refused.value.code == "check_not_tried"
    assert store.needs_trial("ports", 1) and store.trials("ports", 1) == []

    # One server is enough for the others, and unknown is a verdict too.
    unread = Unknown("sshd.port", UnknownReason.ROOT_REQUIRED, "/etc/ssh/sshd_config")
    store.save_trial(_trial(first, "db1", Status.UNKNOWN, unread))
    assert not store.needs_trial("ports", 1)
    store.activate("ports", 1, "web1")
    assert _active(store, "web1") == [("ports", 1)]

    store.save(Check("ports", "two", Author.MODEL), EXAMPLES)
    with pytest.raises(CheckError, match="has seen its verdict"):
        store.activate("ports", 2, "web1")


@pytest.mark.parametrize("why", ["never collected", "failed"])
def test_run_that_judged_nothing_is_not_a_verdict_seen(store, why):
    check = store.save(Check("ports", "v", Author.MODEL), EXAMPLES)
    reason = UnknownReason.NOT_COLLECTED if why == "never collected" else UnknownReason.CHECK_FAILED
    trial = _trial(check, status=Status.UNKNOWN, unknown=Unknown("snapshot", reason))
    if why == "never collected":
        trial = replace(trial, collected_at=None)
    with pytest.raises(CheckError, match="did not run"):
        store.save_trial(trial)
    assert store.needs_trial("ports", 1)


def test_latest_verdict_on_each_server_is_told_as_it_was_seen(store, database):
    admin = UserStore(database).create_admin("admin").id
    check = store.save(Check("ports", "v", Author.MODEL), EXAMPLES)
    unread = Unknown("sshd.port", UnknownReason.TIMED_OUT, "10 seconds")
    store.save_trial(_trial(check, "web1", Status.VULNERABLE), actor=admin)
    latest = store.save_trial(_trial(check, "web1", Status.UNKNOWN, unread, applies=False))
    other = store.save_trial(_trial(check, "db1"))
    assert store.trials("ports", 1) == [other, latest]
    assert latest.tried_at is not None and latest.result.unknown == unread
    with database.transaction() as connection:
        rows = connection.execute("SELECT actor_id FROM check_trials ORDER BY id").fetchall()
    assert rows == [(admin,), (None,), (None,)]


def test_run_by_code_is_kept_and_is_not_an_administrator_having_seen_it(store):
    """AGT-05, SRV-04 (2026-12-21): the draft still has to be tried before it is activated."""
    check = store.save(Check("ports", "v", Author.MODEL), EXAMPLES)
    store.save_trial(_trial(check, "db1", by_code=True))
    [trial] = store.trials("ports", 1)
    assert trial.by_code and store.needs_trial("ports", 1)
    with pytest.raises(CheckError):
        store.activate("ports", 1, "db1")
    store.save_trial(_trial(check, "web1"))
    assert [trial.by_code for trial in store.trials("ports", 1)] == [True, False]
    store.activate("ports", 1, "db1")
    assert _active(store, "db1") == [("ports", 1)]


def test_drafts_that_wait_are_told_newest_first(database, store):
    """SRV-04, AGT-05: who had each written, whether an administrator saw it, and what of it."""
    kim = UserStore(database).create_admin("kim").id
    asked = store.save(Check("ports", "v", Author.MODEL), EXAMPLES, actor=kim)
    store.save_trial(_trial(asked, "web1", Status.VULNERABLE), actor=kim)
    store.save_trial(_trial(asked, "web1", Status.OK), actor=kim)
    store.save_trial(_trial(asked, "db1", Status.OK), actor=kim)
    alone = Check("auto-CVE-2026-1", "v", Author.MODEL, advisories=("CVE-2026-1",))
    alone = store.save(alone, EXAMPLES)
    store.save_trial(_trial(alone, "db1", Status.VULNERABLE, by_code=True))
    store.save(Check("house", "v", Author.ADMIN))
    first, second = store.drafts()
    assert (first.check, first.written_by, first.needs_trial) == (alone, None, True)
    assert first.verdicts == {Status.VULNERABLE: 1}
    assert (second.check, second.written_by, second.needs_trial) == (asked, "kim", False)
    assert second.verdicts == {Status.OK: 2}, "the latest on each server"
    assert first.written_at > second.written_at


def test_only_the_newest_version_of_a_check_waits(store):
    """One that took several tries leaves drafts nobody has to decide on any more."""
    _save(store, source="one")
    store.activate("ports", 1, "web1")
    _save(store, source="two")
    _save(store, source="three")

    def waiting():
        return [(draft.check.name, draft.check.version) for draft in store.drafts()]

    assert waiting() == [("ports", 3)]
    store.dismiss("ports", 3)
    assert waiting() == [], "not the draft before it in its place"
    _save(store, source="four")
    store.activate("ports", 4)
    assert waiting() == []
    store.deactivate("ports", 4)
    assert waiting() == [("ports", 4)], "on no server, it is a draft again"


def test_checks_in_use_are_told_with_the_servers_that_use_them(store, servers):
    """SRV-04: an older version waits under a newer one, and is used again when that is off."""
    _save(store, source="one")
    store.activate("ports", 1)
    _save(store, source="two")
    store.activate("ports", 2, "web1")
    _save(store, source="three")
    _save(store, "house", Author.ADMIN)
    _save(store, "house", Author.ADMIN)

    def told():
        for each in store.in_use():
            for server in each.servers:
                assert store.active(each.check.name, server) == each.check
        return [
            (each.check.name, each.check.version, each.servers, each.replaced)
            for each in store.in_use()
        ]

    house = ("house", 2, ("db1", "web1"), {})
    assert told() == [
        house,
        ("ports", 2, ("web1",), {}),
        ("ports", 1, ("db1",), {"web1": 2}),
    ]
    store.activate("ports", 2, "db1")
    assert told()[2] == ("ports", 1, (), {"db1": 2, "web1": 2}), "it is told all the same"
    store.deactivate("ports", 2)
    assert told() == [house, ("ports", 1, ("db1", "web1"), {})]
    store.dismiss("ports", 1)
    assert told() == [house]


def test_check_in_use_leaves_a_server_registered_again(store, servers):
    """What was activated on the server before it is not in use on the new one (#38)."""
    _save(store, source="one")
    store.activate("ports", 1, "db1")
    _save(store, source="two")
    store.activate("ports", 2)
    servers.remove("web1")
    servers.add(_server("web1"))
    assert [(e.check.version, e.servers, e.replaced) for e in store.in_use()] == [
        (2, ("db1",), {}),
        (1, (), {"db1": 2}),
    ]
    store.activate("ports", 1, "web1")
    assert [(e.check.version, e.servers, e.replaced) for e in store.in_use()] == [
        (2, ("db1",), {}),
        (1, ("web1",), {"db1": 2}),
    ]


def test_verdicts_on_unregistered_servers_are_not_told_of_a_draft(store, servers):
    _save(store)
    servers.remove("db1")
    [draft] = store.drafts()
    assert draft.needs_trial and draft.verdicts == {}


def test_vulnerabilities_that_have_a_check_are_named(store):
    """AGT-05: also those of an older version, and of one an administrator dismissed."""
    first = Check("ports", "v", Author.MODEL, advisories=("CVE-2026-1", "CVE-2026-2"))
    store.save(first, EXAMPLES)
    store.save(replace(first, advisories=("CVE-2026-1",)), EXAMPLES)
    store.dismiss("ports", 2)
    assert store.named(["CVE-2026-1", "CVE-2026-2", "CVE-2026-3"]) == {"CVE-2026-1", "CVE-2026-2"}
    assert store.named([]) == frozenset()


def test_verdict_seen_on_a_server_that_was_unregistered_does_not_count(store, servers):
    """One registered later under its name is another server (#38)."""
    _save(store)
    servers.remove("db1")
    servers.add(_server("db1"))
    assert store.trials("ports", 1) == [] and store.needs_trial("ports", 1)


def test_version_in_use_can_be_applied_to_more_servers_without_another_trial(store, servers):
    """It was approved already, as is one activated before trials were kept."""
    _save(store)
    store.activate("ports", 1, "web1")
    servers.remove("db1")
    assert store.trials("ports", 1) == [] and not store.needs_trial("ports", 1)
    servers.add(_server("app1"))
    store.activate("ports", 1, "app1")
    assert _active(store, "app1") == [("ports", 1)]


def test_check_by_an_administrator_needs_no_trial(store):
    _save(store, "admin_check", Author.ADMIN)
    assert not store.needs_trial("admin_check", 1)
