"""Command-line chat client.

Run:  python -m messenger.cli --user alice --port 8765

Commands:
  @bob hello there     send a message to bob
  /safety bob          show the safety number to compare with bob out-of-band
  /help                show this list
  /quit                leave
"""
import argparse
import asyncio
import sys

from .client import Client, ClientError

HELP = __doc__.split("Commands:")[1].rstrip()


async def _print_incoming(client: Client):
    while True:
        item = await client.incoming.get()
        if item.error:
            print(f"\n[!] from {item.sender}: {item.error}", flush=True)
        else:
            print(f"\n[{item.sender}] {item.text}", flush=True)


async def run(user: str, host: str, port: int):
    client = Client(user, host, port)
    try:
        await client.start()
    except (ClientError, OSError) as e:
        print(f"could not start: {e}")
        return
    print(f"logged in as {user}. Type /help for commands.")
    printer = asyncio.create_task(_print_incoming(client))
    try:
        while True:
            line = await asyncio.to_thread(sys.stdin.readline)
            if not line:
                break
            line = line.strip()
            if not line:
                continue
            if line == "/quit":
                break
            if line == "/help":
                print("Commands:" + HELP)
            elif line.startswith("/safety "):
                try:
                    print(client.safety_number_for(line.split(None, 1)[1].strip()))
                except ClientError as e:
                    print(f"[!] {e}")
            elif line.startswith("@") and " " in line:
                peer, text = line[1:].split(" ", 1)
                try:
                    await client.send_message(peer, text)
                except Exception as e:     # show any send problem, keep the chat open
                    print(f"[!] could not send: {type(e).__name__}: {e}")
            else:
                print("use '@name message', '/safety name', '/help' or '/quit'")
    finally:
        printer.cancel()
        await client.close()


def main():
    parser = argparse.ArgumentParser(description="E2EE messenger client")
    parser.add_argument("--user", required=True, help="your username (a-z, 0-9, _)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    try:
        asyncio.run(run(args.user, args.host, args.port))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
