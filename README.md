# E2EE Messenger

[![tests](https://github.com/brybuilder123/e2ee-messenger/actions/workflows/tests.yml/badge.svg)](https://github.com/brybuilder123/e2ee-messenger/actions/workflows/tests.yml)

An educational end-to-end encrypted messenger in Python, inspired by the Signal
protocol: X3DH-style key agreement, the Double Ratchet, and an untrusted relay
server. Every security claim is backed by an automated test.

> **Status: educational project.** It has **not** been security audited. Do not use
> it to protect real communications.

## What it does

- Two users who have never spoken agree on a secret while one is **offline** (X3DH).
- Every message gets its own key, and old keys are destroyed (**forward secrecy**).
- Fresh Diffie-Hellman keys every turn heal the conversation after a key theft
  (**post-compromise security**).
- Lost, delayed and out-of-order messages are handled safely.
- A **relay server that is assumed hostile** only ever sees public keys and ciphertext.
- **Safety numbers** and trust-on-first-use pinning detect a relay that swaps identity keys.

## Try it in 30 seconds

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1      Mac/Linux: source .venv/bin/activate
pip install -r requirements.txt
python demo.py
```

`demo.py` runs a relay and two users in one process and prints what the relay can
see, the per-turn key rotation, safety numbers, and a tampering attack being caught.

### Real chat in three terminals

```bash
python -m messenger.server --port 8765 --log-traffic     # terminal 1: the relay
python -m messenger.cli --user alice --port 8765         # terminal 2
python -m messenger.cli --user bob --port 8765           # terminal 3
```

In a client: `@bob hello there` sends a message, `/safety bob` shows the safety number
to compare out-of-band, `/help` lists commands, `/quit` leaves. Watch terminal 1: the
relay logs only ciphertext.

### Tests

```bash
python -m pytest -v        # 56 tests
```

## Architecture

```
messenger/
  primitives.py   only module that touches the crypto library (X25519, Ed25519,
                  HKDF-SHA256, HMAC-SHA256, ChaCha20-Poly1305)
  handshake.py    X3DH-style key agreement (signed + one-time prekeys)
  ratchet.py      Double Ratchet: symmetric chains + DH ratchet + skipped keys
  wire.py         strictly length-checked JSON wire format
  safety.py       safety numbers for out-of-band identity verification
  server.py       untrusted relay: stores public bundles, forwards ciphertext
  client.py       all client-side crypto and session management
  cli.py          command-line chat
tests/            56 tests: unit, protocol, and real-network end-to-end
demo.py           narrated demo
THREAT_MODEL.md   attacker model, goals mapped to tests, limitations
```

```
 Alice's client ──ciphertext + public keys──►  RELAY  ──ciphertext──► Bob's client
   (all crypto)           (never holds a private key)                   (all crypto)
```

## How it works

### 1. Handshake (X3DH-style)

Bob uploads a **prekey bundle**: identity key, a signed prekey, and one-time prekeys.
Alice downloads it, **verifies the Ed25519 signature**, and computes:

```
DH1 = DH(IK_A, SPK_B)     DH2 = DH(EK_A, IK_B)
DH3 = DH(EK_A, SPK_B)     DH4 = DH(EK_A, OPK_B)     (if an OPK is available)
shared_secret = HKDF(0xFF*32 || DH1 || DH2 || DH3 || DH4)
```

Bob repeats the same four operations with the roles flipped, then deletes the used
one-time key.

### 2. Double Ratchet

- **Symmetric ratchet:** each message key comes from a chain key through HMAC, and the
  chain key is replaced. HMAC only runs forward, so old keys cannot be recomputed.
- **DH ratchet:** each time the conversation changes direction, the sender generates a
  new key pair and mixes a fresh DH result into the root key, which locks out anyone
  who stole an earlier key.
- **Skipped messages:** keys for messages that have not arrived yet are stored, bounded
  by `MAX_SKIP` (1000 per jump) and `MAX_STORED_KEYS` (2000 total), and deleted after use.
- **Atomic state:** session state is committed only after a message authenticates, so
  forged packets cannot desynchronise or corrupt a conversation.

### 3. The relay

Newline-delimited JSON over TCP. Users register public keys and get a bearer token.
The relay hands out one-time prekeys once each, queues messages for offline users, and
forwards opaque payloads. The `_forward_hook` lets tests and the demo play a malicious
relay.

## Security properties verified by tests

| Property | Example tests |
|---|---|
| Confidentiality and integrity | wrong key, flipped bit, wrong associated data, truncation |
| Prekey authenticity | forged and tampered signed prekeys are rejected |
| One-time use | one-time prekeys and skipped message keys cannot be reused |
| Replay resistance | replayed and already-received messages are rejected |
| Forward secrecy | a stolen chain key cannot decrypt earlier messages |
| Post-compromise security | after the next DH ratchet, a stolen key reveals nothing new |
| Loss and reordering | out-of-order, lost and late-from-old-chain messages decrypt |
| Hostile input | oversized skips, forged counters, malformed JSON, bad base64 |
| Relay is untrusted | plaintext never appears in what the relay stores or sees; tampering is detected |
| Key substitution | changed identity keys are refused; safety numbers match on both sides |

## Limitations

See [THREAT_MODEL.md](THREAT_MODEL.md). The important ones: identity is trust-on-first-use
(verify safety numbers), sessions are in-memory only, the relay uses plain TCP without
TLS, metadata is visible to the relay, and the code is unaudited.

## References

- Signal, [The X3DH Key Agreement Protocol](https://signal.org/docs/specifications/x3dh/)
- Signal, [The Double Ratchet Algorithm](https://signal.org/docs/specifications/doubleratchet/)
- Python [`cryptography`](https://cryptography.io)

## License

MIT
