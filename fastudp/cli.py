from __future__ import annotations

import argparse
import asyncio
import logging
from typing import Any

from .client import FastUDPClient
from .pq import PostQuantumKeyPair, load_public_key
from .server import FastUDPServer


async def run_server(args: argparse.Namespace) -> None:
    logging.basicConfig(level=getattr(logging, args.log_level.upper(), logging.INFO),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    trusted = {} if args.allow_client is not None else None
    for value in args.allow_client or []:
        name, separator, path = value.partition("=")
        if not separator or not name or not path or name in trusted:
            raise ValueError("--allow-client requires a unique client_id=public_key_file")
        trusted[name] = load_public_key(path)
    app = FastUDPServer(identity=PostQuantumKeyPair.load(args.private_key) if args.private_key else None,
                        trusted_clients=trusted, state_dir=args.state_dir, bind=args.bind, port=args.port)
    if args.pair and app.pairing_code is None:
        app.create_invitation()
    if app.pairing_code is not None:
        print("Pairing code (5 minutes, one new client):", app.pairing_code, flush=True)

    @app.get("/ping")
    async def ping(request: Any) -> dict[str, Any]:
        return {"ok": True, "session_id": request.transport.session_id, "client_id": request.transport.client_id}

    @app.post("/echo/{name}")
    async def echo(request: Any, name: str) -> dict[str, Any]:
        try:
            payload = request.json()
        except (ValueError, UnicodeError):
            payload = request.text()
        return {"name": name, "payload": payload, "query": request.query_params, "stream_id": request.stream_id}

    await app.serve()


async def run_client(args: argparse.Namespace) -> None:
    client = FastUDPClient(
        host=args.host, port=args.port,
        identity=PostQuantumKeyPair.load(args.private_key) if args.private_key else None,
        server_public_key=load_public_key(args.server_public_key) if args.server_public_key else None,
        client_id=args.client_id, pairing_code=args.pair_code, state_dir=args.state_dir,
    )
    try:
        session = await client.connect()
        responses = await asyncio.gather(
            session.channel(1).post("/echo/first", json_data={"index": 1}),
            session.channel(2).post("/echo/second", json_data={"index": 2}),
            session.channel(1).get("/ping"),
        )
        for response in responses:
            print(response.status_code, response.json_body())
    finally:
        await client.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="FastUDP with automatic X-Wing identities and pairing")
    sub = parser.add_subparsers(dest="mode", required=True)
    keygen = sub.add_parser("keygen")
    keygen.add_argument("--private", required=True)
    keygen.add_argument("--public", required=True)
    server = sub.add_parser("server")
    server.add_argument("--bind", default="0.0.0.0")
    server.add_argument("--port", type=int, default=9999)
    server.add_argument("--private-key")
    server.add_argument("--allow-client", action="append", metavar="CLIENT_ID=PUBLIC_KEY_FILE")
    server.add_argument("--state-dir")
    server.add_argument("--pair", action="store_true", help="Create a new one-time pairing code")
    server.add_argument("--log-level", default="INFO")
    client = sub.add_parser("client")
    client.add_argument("--host", default="127.0.0.1")
    client.add_argument("--port", type=int, default=9999)
    client.add_argument("--private-key")
    client.add_argument("--server-public-key")
    client.add_argument("--client-id")
    client.add_argument("--pair-code")
    client.add_argument("--state-dir")
    args = parser.parse_args()
    try:
        if args.mode == "keygen":
            identity = PostQuantumKeyPair()
            identity.save(args.private, args.public)
            print("Public key SHA-256:", identity.fingerprint)
        elif args.mode == "server":
            asyncio.run(run_server(args))
        else:
            asyncio.run(run_client(args))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
