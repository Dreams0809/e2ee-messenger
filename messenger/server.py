"""An untrusted relay server.

It stores public prekey bundles and forwards opaque encrypted payloads.
It never holds a private key and cannot read or undetectably change a message.

Protocol: one JSON object per line over TCP. Requests carry an "id" that the
reply echoes; pushed messages ({"op": "message", ...}) carry none.

Run:  python -m messenger.server --port 8765
"""
import argparse
import asyncio
import json
import re
import secrets

from . import primitives as p
from . import wire
from .handshake import PrekeyBundle

USERNAME_RE = re.compile(r"^[a-z0-9_]{1,32}$")
MAX_LINE = 256 * 1024       # bytes per request line
MAX_QUEUE = 1000            # offline messages kept per user


class _Conn:
    """Per-connection state."""

    def __init__(self, writer):
        self.writer = writer
        self.user = None


class RelayServer:
    def __init__(self, log_traffic: bool = False, record: bool = False):
        self._users = {}      # name -> {"keys": dict, "opks": list[bytes], "token": str}
        self._mailbox = {}    # name -> list of undelivered message dicts
        self._online = {}     # name -> StreamWriter
        self._log_traffic = log_traffic
        self.transcript = [] if record else None   # everything the server saw (for demos/tests)

    # -- hook so tests and demos can play a malicious server -----------------
    def _forward_hook(self, message: dict) -> dict:
        return message

    # -- lifecycle -----------------------------------------------------------
    async def start(self, host: str = "127.0.0.1", port: int = 8765):
        return await asyncio.start_server(self._handle, host, port, limit=MAX_LINE)

    async def _handle(self, reader, writer):
        conn = _Conn(writer)
        try:
            while True:
                try:
                    line = await reader.readline()
                except (asyncio.LimitOverrunError, ValueError):
                    break                          # oversized line: drop the connection
                if not line:
                    break
                try:
                    req = json.loads(line)
                    if not isinstance(req, dict):
                        raise ValueError
                except ValueError:
                    await self._send(writer, {"ok": False, "error": "bad json"})
                    continue
                reply = await self._dispatch(req, conn)
                if "id" in req:
                    reply["id"] = req["id"]
                await self._send(writer, reply)
        except ConnectionError:
            pass
        finally:
            if conn.user and self._online.get(conn.user) is writer:
                del self._online[conn.user]
            writer.close()

    @staticmethod
    async def _send(writer, obj: dict) -> bool:
        try:
            writer.write(json.dumps(obj).encode() + b"\n")
            await writer.drain()
            return True
        except ConnectionError:
            return False

    # -- request handling -------------------------------------------------------
    async def _dispatch(self, req: dict, conn: _Conn) -> dict:
        op = req.get("op")
        try:
            if op == "register":
                return self._register(req)
            if op == "login":
                return await self._login(req, conn)
            if conn.user is None:
                return {"ok": False, "error": "login required"}
            if op == "fetch_bundle":
                return self._fetch_bundle(req)
            if op == "send":
                return await self._send_message(req, conn)
            return {"ok": False, "error": "unknown op"}
        except wire.WireError as e:
            return {"ok": False, "error": f"malformed request: {e}"}

    def _register(self, req: dict) -> dict:
        user = req.get("user")
        if not isinstance(user, str) or not USERNAME_RE.match(user):
            return {"ok": False, "error": "username must be 1-32 chars of a-z, 0-9, _"}
        if user in self._users:
            return {"ok": False, "error": "username taken"}
        keys = wire.published_from_dict(req.get("keys"))
        # Hygiene only (the server is untrusted): refuse obviously broken uploads.
        try:
            p.verify(p.ed25519_public_from_bytes(keys["identity_sign"]),
                     keys["signed_prekey_sig"], keys["signed_prekey"])
        except (p.SignatureError, ValueError):
            return {"ok": False, "error": "signed prekey signature is invalid"}
        token = secrets.token_hex(16)
        self._users[user] = {"keys": keys, "opks": list(keys["one_time_prekeys"]),
                             "token": token}
        self._mailbox[user] = []
        return {"ok": True, "token": token}

    async def _login(self, req: dict, conn: _Conn) -> dict:
        user, token = req.get("user"), req.get("token")
        record = self._users.get(user) if isinstance(user, str) else None
        if record is None or not isinstance(token, str) or \
                not secrets.compare_digest(record["token"], token):
            return {"ok": False, "error": "bad credentials"}
        conn.user = user
        self._online[user] = conn.writer
        # Deliver anything that arrived while this user was offline.
        queued, self._mailbox[user] = self._mailbox[user], []
        asyncio.get_running_loop().call_soon(
            lambda: asyncio.ensure_future(self._flush(user, conn.writer, queued)))
        return {"ok": True}

    async def _flush(self, user: str, writer, queued: list):
        for i, message in enumerate(queued):
            if not await self._send(writer, message):
                self._mailbox[user] = queued[i:] + self._mailbox[user]
                return

    def _fetch_bundle(self, req: dict) -> dict:
        record = self._users.get(req.get("user"))
        if record is None:
            return {"ok": False, "error": "no such user"}
        keys = record["keys"]
        opk = record["opks"].pop() if record["opks"] else None   # each OPK handed out once
        bundle = PrekeyBundle(keys["identity_dh"], keys["identity_sign"],
                              keys["signed_prekey"], keys["signed_prekey_sig"], opk)
        return {"ok": True, "bundle": wire.bundle_to_dict(bundle)}

    async def _send_message(self, req: dict, conn: _Conn) -> dict:
        to, payload = req.get("to"), req.get("payload")
        if to not in self._users:
            return {"ok": False, "error": "no such user"}
        if not isinstance(payload, dict):
            return {"ok": False, "error": "payload must be an object"}
        message = self._forward_hook(
            {"op": "message", "from": conn.user, "payload": payload})
        if self.transcript is not None:
            self.transcript.append({"to": to, **message})
        if self._log_traffic:
            packet = payload.get("packet", "")
            print(f"relay: {conn.user} -> {to}  {len(packet)} b64 chars  {packet[:40]}...",
                  flush=True)
        writer = self._online.get(to)
        if writer is not None and await self._send(writer, message):
            return {"ok": True, "delivered": True}
        box = self._mailbox[to]
        if len(box) >= MAX_QUEUE:
            return {"ok": False, "error": "recipient mailbox full"}
        box.append(message)
        return {"ok": True, "delivered": False}


def main():
    parser = argparse.ArgumentParser(description="Untrusted relay for the E2EE messenger")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--log-traffic", action="store_true",
                        help="print what the relay can see (ciphertext only)")
    args = parser.parse_args()

    async def run():
        server = RelayServer(log_traffic=args.log_traffic)
        srv = await server.start(args.host, args.port)
        print(f"relay listening on {args.host}:{args.port}", flush=True)
        async with srv:
            await srv.serve_forever()

    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
