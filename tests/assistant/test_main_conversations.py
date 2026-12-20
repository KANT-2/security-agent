import asyncio
from pathlib import Path
from unittest.mock import create_autospec

import psycopg
import pytest

from agent.assistant import (
    ConversationStore,
    MainConversationDelivery,
    MainConversations,
    MessageRole,
    PostedResult,
    Redactor,
    ResultSummarizer,
)
from agent.assistant.written_summary import WrittenSummary
from agent.results import Finding, FixStatus, ServerReport, Unknown, UnknownReason
from agent.servers import Server, ServerStore
from agent.users import UserStore

FINDING = Finding(
    "web1", "CVE-2024-6387", "Debian:12", "openssh-server", "1:9.2p1-2", FixStatus.NONE
)
REPORT = ServerReport("web1", (FINDING,))


@pytest.fixture
def store(database, empty_database):
    servers = create_autospec(ServerStore, instance=True)
    servers.all.return_value = [
        Server("web1", "10.0.0.5", "scan", Path("/keys/scan"), "ssh-ed25519 AAAA")
    ]
    return ConversationStore(database, Redactor(servers))


@pytest.fixture
def mains(store):
    return MainConversations(store)


@pytest.fixture
def users(database, store):
    accounts = UserStore(database)
    return accounts.sign_up("alice").id, accounts.sign_up("bob").id


def test_each_user_has_one_main_conversation(mains, users):
    """WEB-02: like a chat app's dot, one conversation each that the agent writes in first."""
    alice, bob = users
    first = mains.of(alice)
    assert first.main
    assert mains.of(alice) == first
    other = mains.of(bob)
    assert other.thread_id != first.thread_id
    assert mains.threads() == {first.thread_id, other.thread_id}


def test_two_users_cannot_share_and_one_user_cannot_have_two(database, store, users):
    alice, _ = users
    store.main(alice, "one")
    assert store.main(alice, "two").thread_id == "one"
    with pytest.raises(psycopg.errors.UniqueViolation), database.transaction() as connection:
        connection.execute(
            "INSERT INTO conversations (user_id, title, thread_id, main) VALUES (%s, 't', 'x', true)",
            (alice,),
        )


def test_results_are_kept_as_messages_of_the_main_conversation(mains, store, users):
    alice, _ = users
    posted = mains.post(alice, PostedResult((REPORT,), summary="Patch openssh.", note=""), "a:m1")
    assert (posted.role, posted.provider, posted.model) == (MessageRole.RESULT, "a", "m1")
    conversation = mains.of(alice)
    [kept] = mains.results(conversation)
    assert PostedResult.from_json(kept.content) == PostedResult((REPORT,), summary="Patch openssh.")
    assert mains.latest(conversation) == kept.id
    failure = mains.post(alice, PostedResult(failure="OSError"))
    assert (failure.provider, failure.model) == (None, None)
    assert mains.latest(conversation) == failure.id


def test_an_address_in_a_result_is_kept_as_the_servers_name(mains, users):
    """SEC-04: results are redacted like any message."""
    alice, _ = users
    unknown = Unknown("10.0.0.5", UnknownReason.CONNECTION_FAILED, "10.0.0.5 refused")
    mains.post(alice, PostedResult((ServerReport("web1", unknowns=(unknown,)),)))
    [kept] = mains.results(mains.of(alice))
    assert "10.0.0.5" not in kept.content
    assert PostedResult.from_json(kept.content).reports[0].unknowns[0].subject == "web1"


def test_results_are_given_to_the_model_once_and_only_in_the_main_conversation(mains, store, users):
    alice, bob = users
    main = mains.of(alice)
    other = store.start(alice, "other-thread", "Is web1 safe?")
    first = mains.post(alice, PostedResult((REPORT,)))
    second = mains.post(alice, PostedResult(failure="OSError"))

    assert mains.undelivered(alice, other.thread_id) == []
    assert mains.undelivered(bob, main.thread_id) == []
    assert mains.undelivered(alice, main.thread_id) == [
        (first.id, PostedResult((REPORT,))),
        (second.id, PostedResult(failure="OSError")),
    ]
    assert mains.undelivered(alice, main.thread_id) == []
    third = mains.post(alice, PostedResult(failure="TimeoutError"))
    assert mains.undelivered(alice, main.thread_id) == [
        (third.id, PostedResult(failure="TimeoutError"))
    ]
    assert store.get(main.thread_id).delivered_result_id == third.id


def test_the_app_role_may_change_only_the_delivered_result_of_a_conversation(
    database, store, users
):
    """Who a conversation belongs to, and whether it is the main one, stay as stored."""
    alice, bob = users
    main = MainConversations(store).of(alice)
    for statement in (
        "UPDATE conversations SET main = false",
        f"UPDATE conversations SET user_id = {bob}",
    ):
        with (
            pytest.raises(psycopg.errors.InsufficientPrivilege),
            database.transaction() as connection,
        ):
            connection.execute(statement)
    store.delivered(main.id, 5)
    store.delivered(main.id, 3)
    assert store.get(main.thread_id).delivered_result_id == 5


def test_the_delivery_posts_one_summary_for_every_recipient(mains, users):
    """WEB-02: every user who receives results gets them, and the model writes one summary."""
    summarizer = create_autospec(ResultSummarizer, instance=True)
    summarizer.summarize.return_value = WrittenSummary("Patch openssh.", spec="a:m1")
    delivery = MainConversationDelivery(mains, lambda: list(users), summarizer)

    asyncio.run(delivery.deliver([REPORT]))
    asyncio.run(delivery.failed("OSError"))

    summarizer.summarize.assert_awaited_once_with([REPORT])
    for user in users:
        first, second = mains.results(mains.of(user))
        assert PostedResult.from_json(first.content) == PostedResult(
            (REPORT,), summary="Patch openssh."
        )
        assert (first.provider, first.model) == ("a", "m1")
        assert PostedResult.from_json(second.content) == PostedResult(failure="OSError")


def test_without_a_summary_the_result_says_why_and_names_no_model(mains, users):
    alice, _ = users
    summarizer = create_autospec(ResultSummarizer, instance=True)
    summarizer.summarize.return_value = WrittenSummary(note="the model refused")
    asyncio.run(MainConversationDelivery(mains, lambda: [alice], summarizer).deliver([REPORT]))
    [kept] = mains.results(mains.of(alice))
    assert PostedResult.from_json(kept.content) == PostedResult((REPORT,), note="the model refused")
    assert kept.provider is None


def test_without_a_user_nothing_is_posted(mains, store, users, database):
    """The scheduled scan asks first: without channels it does not scan (OPS-01)."""
    summarizer = create_autospec(ResultSummarizer, instance=True)
    delivery = MainConversationDelivery(mains, list, summarizer)
    assert not delivery.can_post()
    assert MainConversationDelivery(mains, lambda: [users[0]], summarizer).can_post()
    asyncio.run(delivery.deliver([REPORT]))
    asyncio.run(delivery.failed("OSError"))
    summarizer.summarize.assert_not_awaited()
    assert mains.threads() == set()
