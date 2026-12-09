import pytest

from messenger.primitives import (
    DecryptionError, decrypt, dh, encrypt, generate_keypair, kdf,
)


def test_dh_both_sides_agree():
    a_priv, a_pub = generate_keypair()
    b_priv, b_pub = generate_keypair()
    assert dh(a_priv, b_pub) == dh(b_priv, a_pub)


def test_dh_third_party_gets_different_secret():
    a_priv, a_pub = generate_keypair()
    b_priv, b_pub = generate_keypair()
    e_priv, e_pub = generate_keypair()
    assert dh(e_priv, a_pub) != dh(a_priv, b_pub)


def test_encrypt_decrypt_roundtrip():
    key = kdf(b"some secret", b"test")
    blob = encrypt(key, b"hello bob", b"ad")
    assert decrypt(key, blob, b"ad") == b"hello bob"


def test_same_message_encrypts_differently_each_time():
    key = kdf(b"some secret", b"test")
    assert encrypt(key, b"hi") != encrypt(key, b"hi")


def test_wrong_key_fails():
    blob = encrypt(kdf(b"secret one", b"test"), b"hi")
    with pytest.raises(DecryptionError):
        decrypt(kdf(b"secret two", b"test"), blob)


def test_tampered_ciphertext_fails():
    key = kdf(b"some secret", b"test")
    blob = bytearray(encrypt(key, b"hi"))
    blob[-1] ^= 1
    with pytest.raises(DecryptionError):
        decrypt(key, bytes(blob))


def test_wrong_associated_data_fails():
    key = kdf(b"some secret", b"test")
    blob = encrypt(key, b"hi", b"alice->bob")
    with pytest.raises(DecryptionError):
        decrypt(key, blob, b"bob->alice")


def test_truncated_message_fails():
    key = kdf(b"some secret", b"test")
    with pytest.raises(DecryptionError):
        decrypt(key, b"short")


def test_different_info_labels_give_different_keys():
    assert kdf(b"secret", b"label-a") != kdf(b"secret", b"label-b")
