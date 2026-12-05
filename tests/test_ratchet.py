import pytest

from messenger import primitives as p
from messenger.handshake import LocalKeys, initiate, respond
from messenger.ratchet import RatchetError, Session, chain_step


def make_pair():
    a, b = LocalKeys(), LocalKeys()
    sk_a, ad_a, msg = initiate(a, b.take_bundle())
    sk_b, ad_b = respond(b, msg)
    return Session(sk_a, ad_a, True), Session(sk_b, ad_b, False)


def test_messages_flow_both_directions():
    alice, bob = make_pair()
    assert bob.decrypt(alice.encrypt(b"hi bob")) == b"hi bob"
    assert alice.decrypt(bob.encrypt(b"hi alice")) == b"hi alice"


def test_many_messages_in_order():
    alice, bob = make_pair()
    for i in range(50):
        msg = f"message {i}".encode()
        assert bob.decrypt(alice.encrypt(msg)) == msg


def test_chain_step_is_deterministic_and_keys_differ():
    ck0 = b"\x07" * 32
    ck1, mk0 = chain_step(ck0)
    assert chain_step(ck0) == (ck1, mk0)        # same input, same output
    _, mk1 = chain_step(ck1)
    assert len({ck0, ck1, mk0, mk1}) == 4       # all four values distinct


def test_replayed_message_rejected():
    alice, bob = make_pair()
    packet = alice.encrypt(b"pay $10")
    bob.decrypt(packet)
    with pytest.raises(RatchetError):
        bob.decrypt(packet)


def test_tampered_message_rejected_and_session_survives():
    alice, bob = make_pair()
    packet = alice.encrypt(b"hello")
    bad = bytearray(packet)
    bad[-1] ^= 1
    with pytest.raises(p.DecryptionError):
        bob.decrypt(bytes(bad))
    # State did not advance, so the real message still works.
    assert bob.decrypt(packet) == b"hello"


def test_out_of_order_rejected_for_now():
    # Step 6 will make this work; for now we document the limitation.
    alice, bob = make_pair()
    alice.encrypt(b"first")
    second = alice.encrypt(b"second")
    with pytest.raises(RatchetError):
        bob.decrypt(second)


def test_stolen_chain_key_cannot_decrypt_past_messages():
    alice, bob = make_pair()
    past = alice.encrypt(b"secret from the past")
    alice.encrypt(b"another message")
    ck = alice._send_ck                      # attacker steals the current key
    for _ in range(50):                      # tries every key reachable from it
        ck, mk = chain_step(ck)
        with pytest.raises(p.DecryptionError):
            p.decrypt(mk, past[4:], alice._ad + past[:4])


def test_stolen_chain_key_DOES_decrypt_future_messages():
    # Known weakness of a symmetric-only ratchet; Step 5 fixes it.
    alice, bob = make_pair()
    alice.encrypt(b"one")
    stolen = alice._send_ck
    future = alice.encrypt(b"future secret")
    _, mk = chain_step(stolen)
    assert p.decrypt(mk, future[4:], alice._ad + future[:4]) == b"future secret"