"""Symmetric-key ratchet: a new key for every message, old keys destroyed."""
import struct

from . import primitives as p

_MESSAGE_KEY_LABEL = b"\x01"
_CHAIN_KEY_LABEL = b"\x02"
_CHAINS_INFO = b"e2ee-messenger chains v1"


class RatchetError(Exception):
    """Raised when a message arrives out of order or is replayed."""


def chain_step(chain_key: bytes) -> tuple[bytes, bytes]:
    """One turn of the ratchet. Returns (next_chain_key, message_key)."""
    message_key = p.hmac_sha256(chain_key, _MESSAGE_KEY_LABEL)
    next_chain_key = p.hmac_sha256(chain_key, _CHAIN_KEY_LABEL)
    return next_chain_key, message_key


class Session:
    """One side of a conversation, started from the X3DH shared secret."""

    def __init__(self, shared_secret: bytes, associated_data: bytes,
                 is_initiator: bool):
        # Split one secret into two independent chains, one per direction.
        okm = p.kdf(shared_secret, _CHAINS_INFO, length=64)
        alice_to_bob, bob_to_alice = okm[:32], okm[32:]
        if is_initiator:
            self._send_ck, self._recv_ck = alice_to_bob, bob_to_alice
        else:
            self._send_ck, self._recv_ck = bob_to_alice, alice_to_bob
        self._ad = associated_data
        self._send_n = 0
        self._recv_n = 0

    def encrypt(self, plaintext: bytes) -> bytes:
        self._send_ck, message_key = chain_step(self._send_ck)  # old key is gone
        header = struct.pack(">I", self._send_n)                 # message number
        blob = p.encrypt(message_key, plaintext, self._ad + header)
        self._send_n += 1
        return header + blob

    def decrypt(self, packet: bytes) -> bytes:
        if len(packet) < 4:
            raise p.DecryptionError("message too short")
        header, blob = packet[:4], packet[4:]
        (number,) = struct.unpack(">I", header)
        if number != self._recv_n:
            raise RatchetError("unexpected message number (replay or reorder)")

        next_ck, message_key = chain_step(self._recv_ck)
        plaintext = p.decrypt(message_key, blob, self._ad + header)

        # Only advance state AFTER the message authenticated successfully,
        # so garbage from an attacker can't knock the session out of sync.
        self._recv_ck = next_ck
        self._recv_n += 1
        return plaintext