"""Self-contained demo: a relay, two users, and what the relay can actually see.

Run:  python demo.py
Good for screen recordings and interviews. Nothing leaves your machine.
"""
import asyncio
import base64
import json

from messenger.client import Client
from messenger.server import RelayServer


def line(title):
    print(f"\n=== {title} " + "=" * max(0, 60 - len(title)))


async def get(client):
    return await asyncio.wait_for(client.incoming.get(), 5)


async def main():
    server = RelayServer(record=True)
    srv = await server.start("127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    alice, bob = Client("alice", port=port), Client("bob", port=port)

    line("1. Both users publish PUBLIC keys to the relay")
    await alice.start()
    await bob.start()
    stored = server._users["bob"]["keys"]
    print("relay holds for bob: identity key, signed prekey, "
          f"{len(stored['one_time_prekeys'])} one-time prekeys (public only)")

    line("2. Alice messages Bob (handshake + first message in one go)")
    await alice.send_message("bob", "meet at 6, the usual place")
    got = await get(bob)
    print(f"bob decrypts : [{got.sender}] {got.text}")

    line("3. What the relay saw for that message")
    seen = server.transcript[0]
    raw = base64.b64decode(seen["payload"]["packet"])
    print(f"from/to      : {seen['from']} -> {seen['to']}")
    print(f"ciphertext   : {raw.hex()[:64]}...  ({len(raw)} bytes)")
    print("contains the plaintext? ",
          "meet at 6" in json.dumps(server.transcript))

    line("4. Conversation continues; fresh keys every turn")
    await bob.send_message("alice", "see you there")
    print(f"alice decrypts: {(await get(alice)).text}")
    for text in ("bring the documents", "and coffee"):
        await alice.send_message("bob", text)
        await get(bob)
    keys = [base64.b64decode(m["payload"]["packet"])[:32].hex()[:12]
            for m in server.transcript]
    print("ratchet public key per message:", keys)
    print("(a new ratchet key appears whenever the conversation changes direction;\n the per-message encryption key changes on every single message)")

    line("5. Safety numbers: compare these out-of-band to rule out a fake server")
    print("alice sees:", alice.safety_number_for("bob"))
    print("bob   sees:", bob.safety_number_for("alice"))

    line("6. A malicious relay flips one bit in a message")
    original = server._forward_hook

    def evil(message):
        raw = bytearray(base64.b64decode(message["payload"]["packet"]))
        raw[-1] ^= 1
        message["payload"]["packet"] = base64.b64encode(bytes(raw)).decode()
        return message

    server._forward_hook = evil
    await alice.send_message("bob", "transfer $10")
    got = await get(bob)
    print(f"bob's client says: {got.error}")
    server._forward_hook = original

    line("7. The conversation survives the attack")
    await alice.send_message("bob", "ignore that, I'll pay in person")
    print(f"bob decrypts : {(await get(bob)).text}")

    await alice.close()
    await bob.close()
    srv.close()
    await srv.wait_closed()


if __name__ == "__main__":
    asyncio.run(main())
