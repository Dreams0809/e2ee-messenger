"""Glue for the in-browser playground on the project site.

Runs the project's real `messenger` modules under Pyodide. The page plays
the relay: it only ever holds the packets returned by send(), which are
exactly the bytes the real relay would forward.
"""
import json

from messenger import primitives as p
from messenger.handshake import LocalKeys, initiate, respond
from messenger.ratchet import HEADER_LEN, Session, RatchetError
from messenger.safety import safety_number

USERS = ("alice", "bob")


def _other(user):
    return "bob" if user == "alice" else "alice"


class Playground:
    def __init__(self):
        self.reset()

    def reset(self):
        """Fresh keys for both users, then the X3DH handshake."""
        alice, bob = LocalKeys(), LocalKeys()
        bundle = bob.take_bundle()                    # what the relay hands Alice
        secret_a, ad_a, initial = initiate(alice, bundle)
        secret_b, ad_b = respond(bob, initial)

        self.sessions = {
            "alice": Session.initiator(secret_a, ad_a, bundle.signed_prekey),
            "bob": Session.responder(secret_b, ad_b, bob.spk_priv,
                                     p.public_bytes(bob.spk_pub)),
        }
        self.packets = {}
        self.next_id = 1

        ik_a, ik_b = p.public_bytes(alice.ik_pub), p.public_bytes(bob.ik_pub)
        number = safety_number(ik_a, ik_b)
        return json.dumps({
            "alice_identity": ik_a.hex(),
            "bob_identity": ik_b.hex(),
            "signed_prekey": bundle.signed_prekey.hex(),
            "one_time_prekey": bundle.one_time_prekey.hex() if bundle.one_time_prekey else None,
            "ephemeral": initial.ephemeral.hex(),
            "secrets_match": secret_a == secret_b,
            "safety_alice": number,
            "safety_bob": safety_number(ik_b, ik_a),
        })

    def send(self, sender, text):
        try:
            packet = self.sessions[sender].encrypt(text.encode("utf-8"))
        except RatchetError as e:
            return json.dumps({"error": str(e)})
        pid = self.next_id
        self.next_id += 1
        self.packets[pid] = {"from": sender, "packet": packet}
        header = packet[:HEADER_LEN]
        return json.dumps({
            "id": pid,
            "from": sender,
            "to": _other(sender),
            "ratchet_pub": header[:32].hex(),
            "pn": int.from_bytes(header[32:36], "big"),
            "n": int.from_bytes(header[36:40], "big"),
            "size": len(packet),
            "hex": packet.hex(),
        })

    def deliver(self, pid, tamper=False):
        entry = self.packets[pid]
        packet = bytearray(entry["packet"])
        if tamper:
            packet[-1] ^= 1                           # the relay flips one bit
        recipient = _other(entry["from"])
        try:
            text = self.sessions[recipient].decrypt(bytes(packet)).decode("utf-8")
            return json.dumps({"ok": True, "to": recipient, "text": text})
        except p.DecryptionError as e:
            return json.dumps({"ok": False, "to": recipient, "error": f"rejected: {e}"})
        except RatchetError as e:
            return json.dumps({"ok": False, "to": recipient, "error": f"rejected: {e}"})


playground = Playground()
