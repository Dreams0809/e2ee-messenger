"""Wire format: how keys and messages travel as JSON between client and relay.

Everything binary is base64. Every field is length-checked on the way in,
because the other end of the connection is never trusted.
"""
import base64
import binascii

from .handshake import InitialMessage, PrekeyBundle

MAX_ONE_TIME_PREKEYS = 100


class WireError(Exception):
    """Raised when received data is malformed."""


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(value, size: int | None = None) -> bytes:
    if not isinstance(value, str):
        raise WireError("expected a base64 string")
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, binascii.Error):
        raise WireError("invalid base64") from None
    if size is not None and len(raw) != size:
        raise WireError(f"expected {size} bytes, got {len(raw)}")
    return raw


def _need(obj, *names):
    if not isinstance(obj, dict):
        raise WireError("expected an object")
    for name in names:
        if name not in obj:
            raise WireError(f"missing field: {name}")


# ---- what a user uploads when registering (public data only) ----------------

def published_to_dict(exported: dict) -> dict:
    return {
        "identity_dh": b64e(exported["identity_dh"]),
        "identity_sign": b64e(exported["identity_sign"]),
        "signed_prekey": b64e(exported["signed_prekey"]),
        "signed_prekey_sig": b64e(exported["signed_prekey_sig"]),
        "one_time_prekeys": [b64e(k) for k in exported["one_time_prekeys"]],
    }


def published_from_dict(obj) -> dict:
    _need(obj, "identity_dh", "identity_sign", "signed_prekey",
          "signed_prekey_sig", "one_time_prekeys")
    opks = obj["one_time_prekeys"]
    if not isinstance(opks, list) or len(opks) > MAX_ONE_TIME_PREKEYS:
        raise WireError("bad one_time_prekeys")
    return {
        "identity_dh": b64d(obj["identity_dh"], 32),
        "identity_sign": b64d(obj["identity_sign"], 32),
        "signed_prekey": b64d(obj["signed_prekey"], 32),
        "signed_prekey_sig": b64d(obj["signed_prekey_sig"], 64),
        "one_time_prekeys": [b64d(k, 32) for k in opks],
    }


# ---- the bundle a sender downloads -----------------------------------------

def bundle_to_dict(bundle: PrekeyBundle) -> dict:
    return {
        "identity_dh": b64e(bundle.identity_dh),
        "identity_sign": b64e(bundle.identity_sign),
        "signed_prekey": b64e(bundle.signed_prekey),
        "signed_prekey_sig": b64e(bundle.signed_prekey_sig),
        "one_time_prekey": (
            None if bundle.one_time_prekey is None else b64e(bundle.one_time_prekey)
        ),
    }


def bundle_from_dict(obj) -> PrekeyBundle:
    _need(obj, "identity_dh", "identity_sign", "signed_prekey",
          "signed_prekey_sig", "one_time_prekey")
    opk = obj["one_time_prekey"]
    return PrekeyBundle(
        identity_dh=b64d(obj["identity_dh"], 32),
        identity_sign=b64d(obj["identity_sign"], 32),
        signed_prekey=b64d(obj["signed_prekey"], 32),
        signed_prekey_sig=b64d(obj["signed_prekey_sig"], 64),
        one_time_prekey=None if opk is None else b64d(opk, 32),
    )


# ---- the handshake header attached to a first message -----------------------

def initial_to_dict(msg: InitialMessage) -> dict:
    return {
        "identity_dh": b64e(msg.identity_dh),
        "ephemeral": b64e(msg.ephemeral),
        "one_time_prekey": (
            None if msg.one_time_prekey is None else b64e(msg.one_time_prekey)
        ),
    }


def initial_from_dict(obj) -> InitialMessage:
    _need(obj, "identity_dh", "ephemeral", "one_time_prekey")
    opk = obj["one_time_prekey"]
    return InitialMessage(
        identity_dh=b64d(obj["identity_dh"], 32),
        ephemeral=b64d(obj["ephemeral"], 32),
        one_time_prekey=None if opk is None else b64d(opk, 32),
    )
