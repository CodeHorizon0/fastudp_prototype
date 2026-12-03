# FastUDP 0.5.0

Python request routing over a Rust UDP transport with automatic identities,
mutual authentication, pairing, and persistent peer trust. Wire protocol: **v4**.

## Stack

| Component | Implementation |
| --- | --- |
| UDP transport | Rust, [udp-stream 0.0.13](https://github.com/narrowlink/udp-stream), [Tokio](https://tokio.rs/) |
| Python bindings | [PyO3](https://pyo3.rs/), [pyo3-async-runtimes](https://crates.io/crates/pyo3-async-runtimes) |
| Key exchange | Vendored [libpqc](rust/vendor/libpqc/), [dryoc 2.0.1](https://crates.io/crates/dryoc/2.0.1), X-Wing (ML-KEM-768 + X25519) sealed boxes |
| Session cryptography | [cryptography](https://cryptography.io/): ChaCha20-Poly1305 and HKDF-SHA256; Python stdlib HMAC-SHA256 |
| Packaging | [maturin](https://www.maturin.rs/) |
| Private state | Windows DPAPI; POSIX file permissions |

## Install

Requires Python 3.13+ and Rust. Windows also requires MSVC Build Tools with
Desktop development with C++ and Windows SDK.

Windows:

```powershell
.\install.ps1
.\.venv\Scripts\Activate.ps1
```

Linux requires a C compiler:

```sh
python3.13 -m venv .venv
. .venv/bin/activate
python -m pip install --editable . --config-settings=build-args=--profile=release
```

Update both endpoints together. Reinstall after moving the project or changing
Rust code. Run the following commands with `.venv` activated.

## Run

Start the server:

```sh
python -m fastudp server
```

In another terminal on the same computer, under the same OS account:

```sh
python -m fastudp client
```

Keys, client ID, and local pairing are automatic. Both endpoints must use the
same port (default `9999`) and state directory.

For a remote client, transfer the server's `Pairing code` through a trusted
channel. Replace `SERVER_ADDRESS` below with the server's IP or hostname:

```sh
python -m fastudp client --host SERVER_ADDRESS --pair-code "PAIRING_CODE"
```

The code expires after five minutes and enrolls one new client identity.
Subsequent connections omit `--pair-code`. Restart the server with `--pair` to
issue another code; existing trusted clients remain registered.

## Python API

Server:

```python
import asyncio
from fastudp import FastUDPServer

app = FastUDPServer()

@app.post("/echo/{name}")
async def echo(request, name):
    return {"name": name, "body": request.json()}

asyncio.run(app.serve())
```

Client:

```python
import asyncio
from fastudp import FastUDPClient

async def main():
    client = FastUDPClient(host="127.0.0.1", port=9999)
    try:
        session = await client.connect()
        response = await session.channel(1).post("/echo/test", json_data={"ok": True})
        print(response.json_body())
    finally:
        await client.close()

asyncio.run(main())
```

For initial remote pairing, pass `pairing_code="..."`. Read the current code
from `app.pairing_code`, or issue one with `app.create_invitation(ttl=300)`.

## State and configuration

| OS | Default state directory |
| --- | --- |
| Windows | `%LOCALAPPDATA%\FastUDP` |
| Linux | `$XDG_STATE_HOME/fastudp` or `~/.local/state/fastudp` |

Override with `state_dir` or `--state-dir`. Server profiles use `server-PORT`;
the client profile is `client`. The default client ID derives from its key
fingerprint; override with `client_id` or `--client-id`.

Windows protects automatic private state with user-scoped DPAPI. POSIX uses
`0700` profile directories and `0600` private files. Writes use file locking
and atomic replacement. Changed peer keys, corrupt state, and missing private
keys with existing trust records cause errors instead of a trust reset.

Explicit keys remain supported through `identity`, `server_public_key`,
`trusted_clients`, and CLI options `keygen`, `--private-key`,
`--server-public-key`, and `--allow-client`.

## Development

With `.venv` activated:

```sh
python -m pip install maturin
maturin develop
python -m unittest discover -s tests -v
maturin build --release --locked
```

## Limits

Packets are limited to 4096 bytes; handshakes may require IP fragmentation.
Rust queues hold 1024 entries: a full send queue raises `BlockingIOError`,
and a full receive queue drops packets. UDP delivery and ordering are not
guaranteed. Sequence exhaustion requires a new session.

See [PROTOCOL.md](PROTOCOL.md) for packet layouts, authentication, and replay handling.
