"""Simplified X3DH: how Alice and Bob agree on a secret while Bob is offline."""
from dataclasses import dataclass

from . import primitives as p

_F = b"\xff" * 32                      # domain-separation prefix (as in Signal's spec)
_INFO = b"e2ee-messenger X3DH v1"      # label for the derived key


class HandshakeError(Exception):
    """Raised when a handshake message or bundle is invalid."""


@dataclass(frozen=True)
class PrekeyBundle:
    """What Bob publishes to the server (all public data)."""
    identity_dh: bytes            # IK public (X25519)
    identity_sign: bytes          # Ed25519 public key used to verify the signature
    signed_prekey: bytes          # SPK public
    signed_prekey_sig: bytes      # signature over signed_prekey
    one_time_prekey: bytes | None # OPK public, or None if the server ran out


@dataclass(frozen=True)
class InitialMessage:
    """What Alice sends Bob so he can recompute the same secret."""
    identity_dh: bytes            # Alice's IK public
    ephemeral: bytes              # Alice's EK public
    one_time_prekey: bytes | None # which of Bob's OPKs she used


class LocalKeys:
    """All of one user's keys. Private keys never leave this object."""

    def __init__(self, num_one_time_prekeys: int = 5):
        self.ik_priv, self.ik_pub = p.generate_keypair()
        self.sign_priv, self.sign_pub = p.generate_signing_keypair()
        self.spk_priv, self.spk_pub = p.generate_keypair()
        self.spk_sig = p.sign(self.sign_priv, p.public_bytes(self.spk_pub))

        self._opk_privs = {}        # public bytes -> private key (kept secret)
        self._available_opks = []   # public bytes the "server" can hand out
        for _ in range(num_one_time_prekeys):
            priv, pub = p.generate_keypair()
            pub_bytes = p.public_bytes(pub)
            self._opk_privs[pub_bytes] = priv
            self._available_opks.append(pub_bytes)

    def take_bundle(self) -> PrekeyBundle:
        """Simulates the server giving out a bundle (and using up one OPK)."""
        opk = self._available_opks.pop() if self._available_opks else None
        return PrekeyBundle(
            identity_dh=p.public_bytes(self.ik_pub),
            identity_sign=p.public_bytes(self.sign_pub),
            signed_prekey=p.public_bytes(self.spk_pub),
            signed_prekey_sig=self.spk_sig,
            one_time_prekey=opk,
        )

    def export_public(self) -> dict:
        """Everything a user uploads to the relay server. Public data only."""
        return {
            "identity_dh": p.public_bytes(self.ik_pub),
            "identity_sign": p.public_bytes(self.sign_pub),
            "signed_prekey": p.public_bytes(self.spk_pub),
            "signed_prekey_sig": self.spk_sig,
            "one_time_prekeys": list(self._available_opks),
        }


def initiate(alice: LocalKeys, bundle: PrekeyBundle):
    """Alice starts a session. Returns (shared_secret, associated_data, message)."""
    # 1. Verify Bob's signed prekey BEFORE trusting anything in the bundle.
    try:
        p.verify(
            p.ed25519_public_from_bytes(bundle.identity_sign),
            bundle.signed_prekey_sig,
            bundle.signed_prekey,
        )
    except p.SignatureError:
        raise HandshakeError("signed prekey signature is invalid") from None

    # 2. Fresh ephemeral key, used for this one handshake only.
    ek_priv, ek_pub = p.generate_keypair()

    ik_b = p.x25519_public_from_bytes(bundle.identity_dh)
    spk_b = p.x25519_public_from_bytes(bundle.signed_prekey)

    # 3. The Diffie-Hellman operations.
    dh1 = p.dh(alice.ik_priv, spk_b)
    dh2 = p.dh(ek_priv, ik_b)
    dh3 = p.dh(ek_priv, spk_b)
    material = _F + dh1 + dh2 + dh3
    if bundle.one_time_prekey is not None:
        opk_b = p.x25519_public_from_bytes(bundle.one_time_prekey)
        material += p.dh(ek_priv, opk_b)

    shared_secret = p.kdf(material, _INFO)

    # 4. Bind both identities to the session (used as associated data later).
    associated_data = p.public_bytes(alice.ik_pub) + bundle.identity_dh

    message = InitialMessage(
        identity_dh=p.public_bytes(alice.ik_pub),
        ephemeral=p.public_bytes(ek_pub),
        one_time_prekey=bundle.one_time_prekey,
    )
    return shared_secret, associated_data, message


def respond(bob: LocalKeys, msg: InitialMessage):
    """Bob completes the handshake. Returns (shared_secret, associated_data)."""
    ik_a = p.x25519_public_from_bytes(msg.identity_dh)
    ek_a = p.x25519_public_from_bytes(msg.ephemeral)

    # Same four DHs, with the roles flipped.
    dh1 = p.dh(bob.spk_priv, ik_a)
    dh2 = p.dh(bob.ik_priv, ek_a)
    dh3 = p.dh(bob.spk_priv, ek_a)
    material = _F + dh1 + dh2 + dh3

    if msg.one_time_prekey is not None:
        # pop() deletes the private key: each OPK works exactly once.
        opk_priv = bob._opk_privs.pop(msg.one_time_prekey, None)
        if opk_priv is None:
            raise HandshakeError("unknown or already-used one-time prekey")
        material += p.dh(opk_priv, ek_a)

    shared_secret = p.kdf(material, _INFO)
    associated_data = msg.identity_dh + p.public_bytes(bob.ik_pub)
    return shared_secret, associated_data
