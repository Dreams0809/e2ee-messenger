"""Double Ratchet: symmetric-key ratchet + Diffie-Hellman ratchet.

Handles lost, delayed and out-of-order messages by remembering the message
keys of messages that were skipped (bounded, see MAX_SKIP / MAX_STORED_KEYS).
"""
import struct

from . import primitives as p

_MESSAGE_KEY_LABEL = b"\x01"
_CHAIN_KEY_LABEL = b"\x02"
_ROOT_INFO = b"e2ee-messenger root v1"

_DH_LEN = 32
HEADER_LEN = _DH_LEN + 8   # ratchet public key || previous-chain length || message number

MAX_SKIP = 1000            # most messages we will skip ahead in one chain
MAX_STORED_KEYS = 2000     # cap on stored skipped message keys overall


class RatchetError(Exception):
    """Raised when a message is replayed, too old, or too far ahead."""


def chain_step(chain_key: bytes) -> tuple[bytes, bytes]:
    """Symmetric ratchet. Returns (next_chain_key, message_key)."""
    message_key = p.hmac_sha256(chain_key, _MESSAGE_KEY_LABEL)
    next_chain_key = p.hmac_sha256(chain_key, _CHAIN_KEY_LABEL)
    return next_chain_key, message_key


def kdf_rk(root_key: bytes, dh_output: bytes) -> tuple[bytes, bytes]:
    """Root ratchet. Mixes a fresh DH result into the root key.

    Returns (new_root_key, new_chain_key).
    """
    okm = p.kdf(dh_output, _ROOT_INFO, length=64, salt=root_key)
    return okm[:32], okm[32:]


class Session:
    """One side of a conversation. Create with initiator() or responder()."""

    def __init__(self, associated_data: bytes):
        self._ad = associated_data
        self._rk = None            # root key
        self._ck_s = None          # sending chain key
        self._ck_r = None          # receiving chain key
        self._dh_s_priv = None     # our current ratchet private key
        self._dh_s_pub = None      # ... and its public bytes
        self._dh_r = None          # their current ratchet public key (bytes)
        self._ns = 0               # messages sent in the current sending chain
        self._nr = 0               # messages received in the current receiving chain
        self._pn = 0               # length of our previous sending chain
        self._skipped = {}         # (ratchet pub, number) -> message key, oldest first

    @classmethod
    def initiator(cls, shared_secret: bytes, associated_data: bytes,
                  remote_ratchet_pub: bytes) -> "Session":
        """Alice: starts from Bob's signed prekey, which acts as his first ratchet key."""
        s = cls(associated_data)
        priv, pub = p.generate_keypair()
        s._dh_s_priv, s._dh_s_pub = priv, p.public_bytes(pub)
        s._dh_r = remote_ratchet_pub
        remote = p.x25519_public_from_bytes(remote_ratchet_pub)
        s._rk, s._ck_s = kdf_rk(shared_secret, p.dh(priv, remote))
        return s

    @classmethod
    def responder(cls, shared_secret: bytes, associated_data: bytes,
                  ratchet_priv, ratchet_pub: bytes) -> "Session":
        """Bob: his signed prekey pair is his first ratchet key pair."""
        s = cls(associated_data)
        s._rk = shared_secret
        s._dh_s_priv, s._dh_s_pub = ratchet_priv, ratchet_pub
        return s

    def encrypt(self, plaintext: bytes) -> bytes:
        if self._ck_s is None:
            raise RatchetError("cannot send before receiving the first message")
        self._ck_s, message_key = chain_step(self._ck_s)
        header = self._dh_s_pub + struct.pack(">II", self._pn, self._ns)
        blob = p.encrypt(message_key, plaintext, self._ad + header)
        self._ns += 1
        return header + blob

    @staticmethod
    def _skip(chain_key: bytes, nr: int, until: int, ratchet_pub: bytes,
              store: dict) -> tuple[bytes, int]:
        """Advance a receiving chain to `until`, saving the keys we step over."""
        if until - nr > MAX_SKIP:
            raise RatchetError("too many skipped messages")
        while nr < until:
            chain_key, message_key = chain_step(chain_key)
            store[(ratchet_pub, nr)] = message_key
            nr += 1
        return chain_key, nr

    def decrypt(self, packet: bytes) -> bytes:
        if len(packet) < HEADER_LEN:
            raise p.DecryptionError("message too short")
        header, blob = packet[:HEADER_LEN], packet[HEADER_LEN:]
        remote_pub = header[:_DH_LEN]
        pn, n = struct.unpack(">II", header[_DH_LEN:])
        ad = self._ad + header

        # 1. A message we skipped earlier and are now receiving late?
        stored = self._skipped.get((remote_pub, n))
        if stored is not None:
            plaintext = p.decrypt(stored, blob, ad)     # raises if not authentic
            del self._skipped[(remote_pub, n)]          # each key works exactly once
            return plaintext

        # 2. Otherwise work on local copies; commit only if the message authenticates.
        rk, ck_r, ck_s = self._rk, self._ck_r, self._ck_s
        dh_priv, dh_pub = self._dh_s_priv, self._dh_s_pub
        ns, nr, prev = self._ns, self._nr, self._pn
        new_skipped: dict = {}

        if remote_pub != self._dh_r:
            # They sent a new ratchet key. First save keys for any messages
            # still missing from their previous chain, then ratchet.
            if ck_r is not None:
                if pn < nr:
                    raise RatchetError("inconsistent message header")
                ck_r, nr = self._skip(ck_r, nr, pn, self._dh_r, new_skipped)
            try:
                remote = p.x25519_public_from_bytes(remote_pub)
                rk, ck_r = kdf_rk(rk, p.dh(dh_priv, remote))      # new receiving chain
                prev, ns, nr = ns, 0, 0
                dh_priv, new_pub = p.generate_keypair()           # fresh key pair
                dh_pub = p.public_bytes(new_pub)
                rk, ck_s = kdf_rk(rk, p.dh(dh_priv, remote))      # new sending chain
            except ValueError:
                raise p.DecryptionError("invalid ratchet key") from None

        if n < nr:
            raise RatchetError("replayed or already-received message")

        ck_r, nr = self._skip(ck_r, nr, n, remote_pub, new_skipped)
        ck_r, message_key = chain_step(ck_r)
        plaintext = p.decrypt(message_key, blob, ad)   # raises if not authentic

        # Commit.
        self._rk, self._ck_r, self._ck_s = rk, ck_r, ck_s
        self._dh_s_priv, self._dh_s_pub = dh_priv, dh_pub
        self._dh_r = remote_pub
        self._ns, self._nr, self._pn = ns, nr + 1, prev
        self._skipped.update(new_skipped)
        while len(self._skipped) > MAX_STORED_KEYS:
            del self._skipped[next(iter(self._skipped))]   # drop the oldest
        return plaintext
