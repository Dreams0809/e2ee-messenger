"""End-to-end tests: real TCP connections to a real relay on localhost."""
import asyncio
import contextlib
import json

import pytest

from messenger.client import Client, ClientError
from messenger.server import RelayServer


@contextlib.asynccontextmanager
async def relay(server=None):
    server = server or RelayServer(record=True)
    srv = await server.start("127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    clients = []

    async def make(name):
        client = Client(name, "127.0.0.1", port)
        clients.append(client)
        await client.start()
        return client

    try:
        yield server, port, make
    finally:
        for client in clients:
            await client.close()
        srv.close()
        await srv.wait_closed()


async def get(client, timeout=5):
    return await asyncio.wait_for(client.incoming.get(), timeout)


def run(coro):
    return asyncio.run(coro)


def test_conversation_over_the_network():
    async def scenario():
        async with relay() as (_, _, make):
            alice, bob = await make("alice"), await make("bob")
            await alice.send_message("bob", "hi bob")
            got = await get(bob)
            assert (got.sender, got.text) == ("alice", "hi bob")
            await bob.send_message("alice", "hi alice")
            got = await get(alice)
            assert (got.sender, got.text) == ("bob", "hi alice")
            for i in range(5):
                await alice.send_message("bob", f"msg {i}")
                assert (await get(bob)).text == f"msg {i}"
    run(scenario())


def test_message_to_offline_user_is_delivered_on_login():
    async def scenario():
        async with relay() as (_, _, make):
            alice, bob = await make("alice"), await make("bob")
            await bob.close()                          # bob goes offline
            await alice.send_message("bob", "are you there?")
            await alice.send_message("bob", "second message")
            await bob.connect()
            await bob.login()                          # queued messages arrive now
            assert (await get(bob)).text == "are you there?"
            assert (await get(bob)).text == "second message"
    run(scenario())


def test_relay_only_ever_sees_ciphertext():
    async def scenario():
        secret = "launch code 7-7-3-1"
        async with relay() as (server, _, make):
            alice, bob = await make("alice"), await make("bob")
            await alice.send_message("bob", secret)
            assert (await get(bob)).text == secret
            everything = json.dumps(server.transcript) + repr(server._users)
            assert secret not in everything
            assert secret.encode().hex() not in everything
    run(scenario())


def test_server_tampering_is_detected():
    class EvilServer(RelayServer):
        def _forward_hook(self, message):
            import base64
            raw = bytearray(base64.b64decode(message["payload"]["packet"]))
            raw[-1] ^= 1                               # flip one bit of the ciphertext
            message["payload"]["packet"] = base64.b64encode(bytes(raw)).decode()
            return message

    async def scenario():
        async with relay(EvilServer()) as (_, _, make):
            alice, bob = await make("alice"), await make("bob")
            await alice.send_message("bob", "do not alter")
            got = await get(bob)
            assert got.text is None and "DecryptionError" in got.error
    run(scenario())


def test_failed_first_message_does_not_create_a_session():
    class EvilServer(RelayServer):
        def _forward_hook(self, message):
            message["payload"]["packet"] = "AAAA"      # garbage packet
            return message

    async def scenario():
        async with relay(EvilServer()) as (_, _, make):
            alice, bob = await make("alice"), await make("bob")
            await alice.send_message("bob", "hello")
            assert (await get(bob)).error is not None
            assert "alice" not in bob._sessions and "alice" not in bob._pinned
    run(scenario())


def test_safety_numbers_match_on_both_sides():
    async def scenario():
        async with relay() as (_, _, make):
            alice, bob = await make("alice"), await make("bob")
            await alice.send_message("bob", "hi")
            await get(bob)
            assert alice.safety_number_for("bob") == bob.safety_number_for("alice")
    run(scenario())


def test_changed_identity_key_is_refused():
    async def scenario():
        async with relay() as (_, _, make):
            alice, bob = await make("alice"), await make("bob")
            await alice.send_message("bob", "hi")
            await get(bob)
            with pytest.raises(ClientError, match="CHANGED"):
                alice._check_pin("bob", b"\x09" * 32)
    run(scenario())


def test_unknown_recipient_and_duplicate_username_and_bad_name():
    async def scenario():
        async with relay() as (_, port, make):
            alice = await make("alice")
            with pytest.raises(ClientError):
                await alice.send_message("nobody", "hello?")
            impostor = Client("alice", "127.0.0.1", port)
            await impostor.connect()
            with pytest.raises(ClientError, match="taken"):
                await impostor.register()
            await impostor.close()
            bad = Client("Not Valid!", "127.0.0.1", port)
            await bad.connect()
            with pytest.raises(ClientError):
                await bad.register()
            await bad.close()
    run(scenario())


def test_wrong_token_cannot_log_in_and_actions_need_login():
    async def scenario():
        async with relay() as (_, port, make):
            await make("alice")
            thief = Client("alice", "127.0.0.1", port)
            await thief.connect()
            thief._token = "0" * 32
            with pytest.raises(ClientError, match="credentials"):
                await thief.login()
            with pytest.raises(ClientError, match="login"):
                await thief._request("fetch_bundle", user="alice")
            await thief.close()
    run(scenario())


def test_one_time_prekeys_are_handed_out_once_then_run_out():
    async def scenario():
        async with relay() as (server, _, make):
            await make("bob")
            alice = await make("alice")
            seen = set()
            for _ in range(22):                        # bob published 20
                reply = await alice._request("fetch_bundle", user="bob")
                seen.add(reply["bundle"]["one_time_prekey"])
            assert None in seen and len(seen) == 21    # 20 distinct keys, then none
    run(scenario())
