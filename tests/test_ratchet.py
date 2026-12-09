import struct

import pytest

from messenger import primitives as p
from messenger import ratchet
from messenger.handshake import LocalKeys, initiate, respond
from messenger.ratchet import HEADER_LEN, RatchetError, Session, chain_step


def make_pair():
    a, b = LocalKeys(), LocalKeys()
    bundle = b.take_bundle()
    sk_a, ad_a, msg = initiate(a, bundle)
    sk_b, ad_b = respond(b, msg)
    alice = Session.initiator(sk_a, ad_a, bundle.signed_prekey)
    bob = Session.responder(sk_b, ad_b, b.spk_priv, p.public_bytes(b.spk_pub))
    return alice, bob


# ---------------------------------------------------------------- Steps 4-5

def test_messages_flow_both_directions():
    alice, bob = make_pair()
    assert bob.decrypt(alice.encrypt(b"hi bob")) == b"hi bob"
    assert alice.decrypt(bob.encrypt(b"hi alice")) == b"hi alice"


def test_long_conversation_with_bursts():
    alice, bob = make_pair()
    for turn in range(20):
        sender, receiver = (alice, bob) if turn % 2 == 0 else (bob, alice)
        for i in range(1 + turn % 3):                # 1-3 messages per turn
            msg = f"turn {turn} msg {i}".encode()
            assert receiver.decrypt(sender.encrypt(msg)) == msg


def test_chain_step_is_deterministic_and_keys_differ():
    ck0 = b"\x07" * 32
    ck1, mk0 = chain_step(ck0)
    assert chain_step(ck0) == (ck1, mk0)
    _, mk1 = chain_step(ck1)
    assert len({ck0, ck1, mk0, mk1}) == 4


def test_ratchet_key_rotates_on_each_turn():
    alice, bob = make_pair()
    p1, p2 = alice.encrypt(b"1"), alice.encrypt(b"2")
    assert p1[:32] == p2[:32]                 # same turn, same ratchet key
    bob.decrypt(p1)
    bob.decrypt(p2)
    reply = bob.encrypt(b"reply")
    alice.decrypt(reply)
    p3 = alice.encrypt(b"3")
    assert p3[:32] != p1[:32]                 # new turn, new ratchet key
    assert reply[:32] != p1[:32]


def test_responder_cannot_send_first():
    _, bob = make_pair()
    with pytest.raises(RatchetError):
        bob.encrypt(b"too early")


def test_replayed_message_rejected():
    alice, bob = make_pair()
    packet = alice.encrypt(b"pay $10")
    bob.decrypt(packet)
    with pytest.raises(RatchetError):
        bob.decrypt(packet)


def test_tampered_body_rejected_and_session_survives():
    alice, bob = make_pair()
    packet = alice.encrypt(b"hello")
    bad = bytearray(packet)
    bad[-1] ^= 1
    with pytest.raises(p.DecryptionError):
        bob.decrypt(bytes(bad))
    assert bob.decrypt(packet) == b"hello"     # state did not advance


def test_tampered_ratchet_key_rejected_and_session_survives():
    alice, bob = make_pair()
    packet = alice.encrypt(b"hello")
    bad = bytearray(packet)
    bad[0] ^= 1                                # corrupt the ratchet public key
    with pytest.raises(p.DecryptionError):
        bob.decrypt(bytes(bad))
    assert bob.decrypt(packet) == b"hello"


def test_stolen_chain_key_cannot_decrypt_past_messages():
    alice, bob = make_pair()
    past = alice.encrypt(b"secret from the past")
    alice.encrypt(b"another message")
    ck = alice._ck_s
    for _ in range(50):
        ck, mk = chain_step(ck)
        with pytest.raises(p.DecryptionError):
            p.decrypt(mk, past[HEADER_LEN:], alice._ad + past[:HEADER_LEN])


def test_conversation_heals_after_key_theft():
    alice, bob = make_pair()
    bob.decrypt(alice.encrypt(b"a1"))
    alice.decrypt(bob.encrypt(b"b1"))
    stolen = alice._ck_s                       # attacker steals Alice's sending chain key

    a2 = alice.encrypt(b"a2")                  # still in the stolen chain
    _, mk = chain_step(stolen)
    assert p.decrypt(mk, a2[HEADER_LEN:], alice._ad + a2[:HEADER_LEN]) == b"a2"

    bob.decrypt(a2)
    alice.decrypt(bob.encrypt(b"b2"))          # Bob replied: Alice does a DH ratchet
    a3 = alice.encrypt(b"a3")
    ck = stolen
    for _ in range(50):                        # nothing reachable from the stolen key works
        ck, mk = chain_step(ck)
        with pytest.raises(p.DecryptionError):
            p.decrypt(mk, a3[HEADER_LEN:], alice._ad + a3[:HEADER_LEN])


# ------------------------------------------------------------------- Step 6

def test_out_of_order_within_a_chain():
    alice, bob = make_pair()
    m0, m1, m2 = (alice.encrypt(t) for t in (b"zero", b"one", b"two"))
    assert bob.decrypt(m2) == b"two"          # arrives first
    assert bob.decrypt(m0) == b"zero"
    assert bob.decrypt(m1) == b"one"


def test_lost_message_does_not_block_later_ones():
    alice, bob = make_pair()
    m0, _lost, m2 = (alice.encrypt(t) for t in (b"zero", b"lost", b"two"))
    assert bob.decrypt(m0) == b"zero"
    assert bob.decrypt(m2) == b"two"
    assert alice.decrypt(bob.encrypt(b"got 0 and 2")) == b"got 0 and 2"
    assert bob.decrypt(alice.encrypt(b"still fine")) == b"still fine"


def test_late_message_from_a_previous_chain():
    alice, bob = make_pair()
    a0 = alice.encrypt(b"a0")
    a1 = alice.encrypt(b"a1")                 # will arrive late
    bob.decrypt(a0)
    alice.decrypt(bob.encrypt(b"b0"))         # Alice ratchets
    a2 = alice.encrypt(b"a2")                 # new chain
    assert bob.decrypt(a2) == b"a2"           # Bob ratchets, saving the key for a1
    assert bob.decrypt(a1) == b"a1"           # the straggler still decrypts


def test_late_first_messages_decrypt_after_ratchet():
    alice, bob = make_pair()
    m0, m1 = alice.encrypt(b"first"), alice.encrypt(b"second")
    assert bob.decrypt(m1) == b"second"       # m0 lost in transit, m1 arrives first
    assert bob.decrypt(m0) == b"first"


def test_skipped_message_cannot_be_replayed():
    alice, bob = make_pair()
    m0, m1 = alice.encrypt(b"zero"), alice.encrypt(b"one")
    bob.decrypt(m1)
    bob.decrypt(m0)                           # consumed the stored key
    with pytest.raises(RatchetError):
        bob.decrypt(m0)
    with pytest.raises(RatchetError):
        bob.decrypt(m1)


def test_tampered_late_message_does_not_burn_the_stored_key():
    alice, bob = make_pair()
    m0, m1 = alice.encrypt(b"zero"), alice.encrypt(b"one")
    bob.decrypt(m1)
    bad = bytearray(m0)
    bad[-1] ^= 1
    with pytest.raises(p.DecryptionError):
        bob.decrypt(bytes(bad))
    assert bob.decrypt(m0) == b"zero"         # genuine copy still works


def test_too_many_skipped_messages_rejected_and_session_survives():
    alice, bob = make_pair()
    first = alice.encrypt(b"first")
    for _ in range(ratchet.MAX_SKIP + 1):
        alice.encrypt(b"filler")
    far = alice.encrypt(b"far ahead")
    with pytest.raises(RatchetError):
        bob.decrypt(far)
    assert bob.decrypt(first) == b"first"     # nothing was corrupted


def test_forged_huge_message_number_rejected_quickly():
    alice, bob = make_pair()
    packet = alice.encrypt(b"x")
    forged = packet[:32] + struct.pack(">II", 0, 2**32 - 1) + packet[40:]
    with pytest.raises(RatchetError):
        bob.decrypt(forged)
    assert bob.decrypt(packet) == b"x"


def test_stored_key_cap_evicts_oldest(monkeypatch):
    monkeypatch.setattr(ratchet, "MAX_STORED_KEYS", 3)
    alice, bob = make_pair()
    msgs = [alice.encrypt(f"m{i}".encode()) for i in range(8)]
    bob.decrypt(msgs[7])                      # skips 0..6, only the newest 3 are kept
    assert len(bob._skipped) == 3
    assert bob.decrypt(msgs[6]) == b"m6"      # recent: still recoverable
    with pytest.raises(RatchetError):
        bob.decrypt(msgs[0])                  # evicted: gone for good
