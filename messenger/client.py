"""Messaging client: does all the cryptography; the relay only moves bytes.

Sessions live in memory only. Restarting a client loses its sessions and keys.
"""
import asyncio
import itertools
import json
from dataclasses import dataclass

from . import primitives as p
from . import wire
from .handshake import HandshakeError, LocalKeys, initiate, respond
from .ratchet import RatchetError, Session
from .safety import safety_number
from .server import MAX_LINE


class ClientError(Exception):
    """Raised for protocol-level problems (server errors, changed identity keys)."""


@dataclass
class Incoming:
    """Something that arrived: either a decrypted message or an error."""
    sender: str
    text: str | None
    error: str | None = None


class Client:
    def __init__(self, user: str, host: str = "127.0.0.1", port: int = 8765,
                 num_one_time_prekeys: int = 20):
        self.user = user
        self.host, self.port = host, port
        self.keys = LocalKeys(num_one_time_prekeys)
        self.incoming: asyncio.Queue = asyncio.Queue()

        self._sessions: dict[str, Session] = {}
        self._pending_initial = {}      # peer -> InitialMessage, sent until they reply
        self._pinned: dict[str, bytes] = {}   # peer -> identity key (trust on first use)
        self._token = None
        self._ids = itertools.count(1)
        self._waiting: dict[int, asyncio.Future] = {}
        self._reader = self._writer = self._read_task = None

    # ---- connection -------------------------------------------------------
    async def connect(self):
        self._reader, self._writer = await asyncio.open_connection(
            self.host, self.port, limit=MAX_LINE)
        self._read_task = asyncio.create_task(self._read_loop())

    async def close(self):
        if self._writer is not None:
            self._writer.close()
        if self._read_task is not None:
            await asyncio.gather(self._read_task, return_exceptions=True)
        self._reader = self._writer = self._read_task = None

    async def start(self):
        """Connect, publish our public keys, and log in."""
        await self.connect()
        await self.register()
        await self.login()

    async def register(self):
        reply = await self._request(
            "register", user=self.user,
            keys=wire.published_to_dict(self.keys.export_public()))
        self._token = reply["token"]

    async def login(self):
        await self._request("login", user=self.user, token=self._token)

    async def _request(self, op: str, **fields) -> dict:
        request_id = next(self._ids)
        future = asyncio.get_running_loop().create_future()
        self._waiting[request_id] = future
        self._writer.write(
            json.dumps({"op": op, "id": request_id, **fields}).encode() + b"\n")
        await self._writer.drain()
        reply = await future
        if not reply.get("ok"):
            raise ClientError(reply.get("error", "request failed"))
        return reply

    async def _read_loop(self):
        try:
            while True:
                line = await self._reader.readline()
                if not line:
                    break
                try:
                    msg = json.loads(line)
                    if not isinstance(msg, dict):
                        continue
                except ValueError:
                    continue
                waiter = self._waiting.pop(msg.get("id"), None)
                if waiter is not None:
                    if not waiter.done():
                        waiter.set_result(msg)
                elif msg.get("op") == "message":
                    self._on_message(msg)
        except (ConnectionError, asyncio.LimitOverrunError, ValueError):
            pass
        finally:
            for waiter in self._waiting.values():
                if not waiter.done():
                    waiter.set_exception(ConnectionError("connection lost"))
            self._waiting.clear()

    # ---- identity pinning (trust on first use) -----------------------------
    def _check_pin(self, peer: str, identity: bytes):
        known = self._pinned.get(peer)
        if known is not None and known != identity:
            raise ClientError(
                f"identity key for {peer} CHANGED - possible impersonation; "
                "compare safety numbers before trusting")

    def safety_number_for(self, peer: str) -> str:
        identity = self._pinned.get(peer)
        if identity is None:
            raise ClientError(f"no session with {peer} yet")
        return safety_number(p.public_bytes(self.keys.ik_pub), identity)

    # ---- sending -------------------------------------------------------------
    async def send_message(self, to: str, text: str):
        session = self._sessions.get(to)
        if session is None:
            reply = await self._request("fetch_bundle", user=to)
            bundle = wire.bundle_from_dict(reply["bundle"])
            self._check_pin(to, bundle.identity_dh)
            secret, ad, initial = initiate(self.keys, bundle)   # verifies the signature
            session = Session.initiator(secret, ad, bundle.signed_prekey)
            self._pinned.setdefault(to, bundle.identity_dh)
            self._sessions[to] = session
            self._pending_initial[to] = initial

        payload = {"packet": wire.b64e(session.encrypt(text.encode("utf-8")))}
        initial = self._pending_initial.get(to)
        if initial is not None:
            # Until they answer, every message carries the handshake header,
            # so it still works if messages arrive out of order.
            payload["initial"] = wire.initial_to_dict(initial)
        await self._request("send", to=to, payload=payload)

    # ---- receiving -------------------------------------------------------------
    def _on_message(self, msg: dict):
        sender = msg.get("from") if isinstance(msg.get("from"), str) else "?"
        try:
            payload = msg.get("payload")
            if not isinstance(payload, dict):
                raise wire.WireError("payload is not an object")
            packet = wire.b64d(payload.get("packet"))

            session = self._sessions.get(sender)
            created = None
            if session is None:
                if payload.get("initial") is None:
                    raise ClientError("message without a session or handshake header")
                initial = wire.initial_from_dict(payload["initial"])
                self._check_pin(sender, initial.identity_dh)
                secret, ad = respond(self.keys, initial)
                session = Session.responder(
                    secret, ad, self.keys.spk_priv, p.public_bytes(self.keys.spk_pub))
                created = initial

            text = session.decrypt(packet)      # raises if forged, replayed or garbled

            if created is not None:             # only trust a new peer once a message verifies
                self._sessions[sender] = session
                self._pinned.setdefault(sender, created.identity_dh)
            self._pending_initial.pop(sender, None)
            self.incoming.put_nowait(Incoming(sender, text.decode("utf-8", "replace")))
        except (wire.WireError, ClientError, HandshakeError, p.DecryptionError,
                RatchetError, ValueError) as e:
            self.incoming.put_nowait(Incoming(sender, None, f"{type(e).__name__}: {e}"))
