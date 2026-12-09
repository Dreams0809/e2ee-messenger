import pytest

from messenger import wire
from messenger.handshake import LocalKeys, initiate
from messenger.safety import safety_number


def test_bundle_roundtrip():
    bundle = LocalKeys().take_bundle()
    assert wire.bundle_from_dict(wire.bundle_to_dict(bundle)) == bundle


def test_initial_message_roundtrip():
    _, _, initial = initiate(LocalKeys(), LocalKeys().take_bundle())
    assert wire.initial_from_dict(wire.initial_to_dict(initial)) == initial


def test_published_keys_roundtrip():
    exported = LocalKeys(num_one_time_prekeys=4).export_public()
    assert wire.published_from_dict(wire.published_to_dict(exported)) == exported


def test_wrong_length_field_rejected():
    obj = wire.bundle_to_dict(LocalKeys().take_bundle())
    obj["signed_prekey"] = wire.b64e(b"short")
    with pytest.raises(wire.WireError):
        wire.bundle_from_dict(obj)


def test_bad_base64_rejected():
    with pytest.raises(wire.WireError):
        wire.b64d("!!not base64!!")


def test_missing_and_mistyped_fields_rejected():
    with pytest.raises(wire.WireError):
        wire.bundle_from_dict({"identity_dh": "x"})
    with pytest.raises(wire.WireError):
        wire.bundle_from_dict("not an object")
    with pytest.raises(wire.WireError):
        wire.b64d(12345)


def test_too_many_one_time_prekeys_rejected():
    obj = wire.published_to_dict(LocalKeys(num_one_time_prekeys=1).export_public())
    obj["one_time_prekeys"] = obj["one_time_prekeys"] * (wire.MAX_ONE_TIME_PREKEYS + 1)
    with pytest.raises(wire.WireError):
        wire.published_from_dict(obj)


def test_safety_number_is_symmetric_and_well_formed():
    a, b = b"\x01" * 32, b"\x02" * 32
    number = safety_number(a, b)
    assert number == safety_number(b, a)
    assert len(number.replace(" ", "")) == 30 and number.replace(" ", "").isdigit()


def test_safety_number_changes_when_an_identity_changes():
    a, b, c = b"\x01" * 32, b"\x02" * 32, b"\x03" * 32
    assert safety_number(a, b) != safety_number(a, c)
