"""Safety numbers: a short code two people compare out-of-band.

If Alice and Bob see the same number (read aloud, or on a QR code, over a
channel the server does not control), then no one swapped identity keys.
"""
import hashlib


def safety_number(identity_a: bytes, identity_b: bytes) -> str:
    """Return the same 30-digit code for both sides, whatever the order."""
    first, second = sorted((identity_a, identity_b))
    digest = hashlib.sha256(b"e2ee-messenger safety v1" + first + second).digest()
    digits = str(int.from_bytes(digest[:16], "big") % 10**30).zfill(30)
    return " ".join(digits[i:i + 6] for i in range(0, 30, 6))
