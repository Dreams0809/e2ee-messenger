import dataclasses

import pytest

from messenger import primitives as p
from messenger.handshake import HandshakeError, LocalKeys, initiate, respond


def test_both_sides_derive_same_secret():
    alice, bob = LocalKeys(), LocalKeys()
    sk_a, ad_a, msg = initiate(alice, bob.take_bundle())
    sk_b, ad_b = respond(bob, msg)
    assert sk_a == sk_b
    assert ad_a == ad_b


def test_works_without_one_time_prekey():
    alice, bob = LocalKeys(), LocalKeys(num_one_time_prekeys=0)
    bundle = bob.take_bundle()
    assert bundle.one_time_prekey is None
    sk_a, _, msg = initiate(alice, bundle)
    sk_b, _ = respond(bob, msg)
    assert sk_a == sk_b


def test_forged_signed_prekey_rejected():
    # A malicious server swaps in Mallory's prekey but can't sign it as Bob.
    alice, bob, mallory = LocalKeys(), LocalKeys(), LocalKeys()
    bundle = bob.take_bundle()
    forged = dataclasses.replace(
        bundle, signed_prekey=p.public_bytes(mallory.spk_pub)
    )
    with pytest.raises(HandshakeError):
        initiate(alice, forged)


def test_tampered_signature_rejected():
    alice, bob = LocalKeys(), LocalKeys()
    bundle = bob.take_bundle()
    bad_sig = bytearray(bundle.signed_prekey_sig)
    bad_sig[0] ^= 1
    forged = dataclasses.replace(bundle, signed_prekey_sig=bytes(bad_sig))
    with pytest.raises(HandshakeError):
        initiate(alice, forged)


def test_one_time_prekey_cannot_be_reused():
    bob, alice1, alice2 = LocalKeys(), LocalKeys(), LocalKeys()
    bundle = bob.take_bundle()
    _, _, msg1 = initiate(alice1, bundle)
    respond(bob, msg1)                      # first use: fine
    _, _, msg2 = initiate(alice2, bundle)   # replaying the same bundle
    with pytest.raises(HandshakeError):
        respond(bob, msg2)


def test_each_handshake_gives_a_fresh_secret():
    alice, bob = LocalKeys(), LocalKeys()
    bundle = bob.take_bundle()
    sk1, _, _ = initiate(alice, bundle)
    sk2, _, _ = initiate(alice, bundle)
    assert sk1 != sk2


def test_unknown_one_time_prekey_rejected():
    alice, bob = LocalKeys(), LocalKeys()
    _, _, msg = initiate(alice, bob.take_bundle())
    bogus = dataclasses.replace(msg, one_time_prekey=b"\x01" * 32)
    with pytest.raises(HandshakeError):
        respond(bob, bogus)


def test_associated_data_binds_both_identities():
    alice, bob = LocalKeys(), LocalKeys()
    _, ad, _ = initiate(alice, bob.take_bundle())
    assert ad == p.public_bytes(alice.ik_pub) + p.public_bytes(bob.ik_pub)


def test_export_public_contains_only_public_data():
    keys = LocalKeys(num_one_time_prekeys=3)
    exported = keys.export_public()
    assert len(exported["one_time_prekeys"]) == 3
    assert set(exported) == {
        "identity_dh", "identity_sign", "signed_prekey",
        "signed_prekey_sig", "one_time_prekeys",
    }
