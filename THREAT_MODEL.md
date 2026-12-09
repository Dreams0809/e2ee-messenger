# Threat model

## What is being protected

The contents and integrity of messages between two users, and the secrecy of
past messages if a device is later compromised.

## Actors and assumptions

| Actor | Capabilities assumed |
|---|---|
| **Network attacker** | Reads, drops, delays, reorders, replays and modifies all traffic. |
| **Malicious relay** | Everything the network attacker can do, plus stores all public keys and ciphertext, chooses which prekey bundle to hand out, and can impersonate usernames. |
| **Device thief (later)** | Obtains a user's current key material at one point in time. |

Users' devices are trusted at the moment they run the client. The `cryptography`
library and the OS random number generator are trusted.

## Security goals and where they are enforced

| Goal | Mechanism | Evidence (tests) |
|---|---|---|
| Message confidentiality | ChaCha20-Poly1305 with a unique key per message | `test_wrong_key_fails`, `test_relay_only_ever_sees_ciphertext` |
| Message integrity and authenticity | AEAD tag; header bound as associated data | `test_tampered_*`, `test_server_tampering_is_detected` |
| Forged-prekey resistance | Ed25519 signature on the signed prekey, checked before use | `test_forged_signed_prekey_rejected`, `test_tampered_signature_rejected` |
| Replay resistance | Message numbers; consumed keys are deleted | `test_replayed_message_rejected`, `test_skipped_message_cannot_be_replayed` |
| Forward secrecy | One-way chain ratchet; one-time prekeys deleted after use | `test_stolen_chain_key_cannot_decrypt_past_messages`, `test_one_time_prekey_cannot_be_reused` |
| Post-compromise security | DH ratchet mixes fresh randomness each turn | `test_conversation_heals_after_key_theft` |
| Resilience to loss and reordering | Bounded store of skipped message keys | `test_out_of_order_*`, `test_late_message_from_a_previous_chain` |
| Resilience to hostile input | Length-checked wire format; state committed only after authentication; skip limits | `test_forged_huge_message_number_rejected_quickly`, `test_failed_first_message_does_not_create_a_session`, `tests/test_wire_and_safety.py` |
| Detection of key substitution | Trust-on-first-use pinning and safety numbers | `test_changed_identity_key_is_refused`, `test_safety_numbers_match_on_both_sides` |

## Out of scope (not defended)

- **Metadata.** The relay sees who talks to whom, when, and how large messages are.
- **Compromised endpoints.** Malware or a stolen unlocked device defeats everything.
- **Traffic analysis, padding, and timing side channels.**
- **Transport encryption.** The relay uses plain TCP. Message contents are protected
  end to end, but login tokens and metadata travel in the clear. A deployment would
  put TLS in front.
- **Denial of service.** There is no rate limiting, and an attacker can drain a
  user's one-time prekeys or fill a mailbox (capped at 1000 messages).

## Known limitations

1. **Identity is trust-on-first-use.** A malicious relay can hand out a fake bundle the
   first time two users talk, and become a man in the middle. Safety numbers
   (`/safety <user>`) let users detect this by comparing the code over another channel.
   Nothing forces them to.
2. **Usernames are first-come, first-served** with no account recovery, and the relay
   keeps registrations in memory only.
3. **Sessions are not persisted.** Restarting a client loses its keys and conversations.
4. **Simultaneous first contact** (both users messaging each other for the first time at
   the same moment) is not reconciled; one side will show an error.
5. **Skipped-key storage trades off forward secrecy.** Keys for messages that were
   skipped stay in memory until they are used or evicted (at most 2000 are kept).
6. **Two identity keys.** Signal uses one key for both signing and DH; this project uses
   separate X25519 and Ed25519 keys for simplicity.
7. **No deniability, no multi-device, no group chats.**
8. **Not audited.** This is an educational implementation, not production software.
