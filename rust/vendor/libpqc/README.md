# libpqc

Native C ABI and WebAssembly bindings around `dryoc` 2.0.1 for post-quantum sealed-box encryption.

## Cryptographic profile

- KEM: X-Wing, combining ML-KEM-768 and X25519
- HPKE mode: base mode
- KDF: HKDF-SHA256
- AEAD: ChaCha20-Poly1305
- Sender authentication: not provided by sealed boxes

The `dryoc` 2.0.x sealed-box wire format is:

```text
X-Wing encapsulated key (1120 bytes)
|| encrypted message
|| Poly1305 tag (16 bytes)
```

The fixed ciphertext overhead is 1136 bytes. The library reports its key sizes and overhead through exported functions, so callers should not hardcode them.

## Exported API

All functions use C calling convention. Input parameters are byte pointers plus explicit lengths. They are not NUL-terminated strings. UTF-8 text should be passed as UTF-8 bytes and decoded by the caller after decryption.

| Function | Purpose |
|---|---|
| `pqc_get_version` | Library version |
| `pqc_get_algorithm` | Active cryptographic profile |
| `pqc_public_key_size` | X-Wing public-key size |
| `pqc_secret_key_size` | X-Wing secret-key size |
| `pqc_ciphertext_overhead` | Sealed-box overhead |
| `pqc_max_message_size` | Maximum plaintext size (64 MiB) |
| `pqc_keypair_generate` | Generate a public/private key pair |
| `pqc_public_key_from_secret` | Derive the public key from a private key |
| `pqc_encrypt` | Encrypt bytes to binary ciphertext |
| `pqc_decrypt` | Decrypt binary ciphertext |
| `pqc_encrypt_base64` | Encrypt bytes and return Base64 ciphertext |
| `pqc_decrypt_base64` | Decrypt Base64 ciphertext |
| `pqc_base64_encode` | Encode arbitrary bytes as Base64 |
| `pqc_base64_decode` | Decode Base64 to bytes |
| `pqc_buffer_free` | Zeroize and release a returned buffer |
| `pqc_last_error_message` | Last error for the calling thread |
| `pqc_status_string` | Human-readable status code |

### Status codes

| Code | Name | Meaning |
|---:|---|---|
| 0 | `PQC_OK` | Success |
| 1 | `PQC_INVALID_ARGUMENT` | Null or otherwise invalid argument |
| 2 | `PQC_INVALID_LENGTH` | Unsupported length or malformed ciphertext length |
| 3 | `PQC_INVALID_KEY` | Invalid key size or key representation |
| 4 | `PQC_AUTHENTICATION_FAILED` | Ciphertext was modified or does not belong to this private key |
| 5 | `PQC_INVALID_ENCODING` | Invalid Base64 input |
| 6 | `PQC_INTERNAL_ERROR` | A Rust panic was caught at the FFI boundary |

On a non-zero status, call `pqc_last_error_message()` on the same thread for the diagnostic message.

## Build on Windows 11 x64

Requirements:

- Rust 1.89 or newer
- Visual Studio C++ Build Tools with the MSVC toolchain

From the project directory:

```bat
rustup target add x86_64-pc-windows-msvc
build-windows-x64.bat
```

Output:

```text
target\x86_64-pc-windows-msvc\release\libpqc.dll
```

Header:

```text
include\libpqc.h
```

To build for the default host target instead:

```bat
cargo build --release
```

## Build on Linux

```sh
chmod +x build-linux.sh
./build-linux.sh
```

Output: `target/release/libpqc.so`. Cargo's raw artifact is `target/release/liblibpqc.so`; the script copies it to the consistent public filename.

## Build on macOS

```sh
chmod +x build-macos.sh
./build-macos.sh
```

Output: `target/release/libpqc.dylib`.

## C usage

See `examples/c_example.c`. A typical caller:

1. Calls `pqc_keypair_generate` once for the recipient.
2. Publishes the public key and stores the private key securely.
3. Uses `pqc_encrypt` or `pqc_encrypt_base64` for each message.
4. Uses `pqc_decrypt` or `pqc_decrypt_base64` with the private key.
5. Calls `pqc_buffer_free` for every output buffer returned by the library.

The example includes `../include/libpqc.h` relative to the C source file. GCC does not automatically search sibling directories. A bare `gcc c_example.c` now finds the header, but linking still requires the compiled library.

Windows x64 (MinGW-w64 GCC, after building the DLL):

```powershell
cd examples
.\build-c.bat
.\c_example.exe
```

The script links directly against the DLL and copies it next to the executable. Equivalent manual commands from `examples`:

```powershell
gcc -std=c11 -Wall -Wextra c_example.c ..\target\release\libpqc.dll -o c_example.exe
Copy-Item ..\target\release\libpqc.dll .
.\c_example.exe
```

On Linux/macOS, first run the native build script, then:

```sh
cd examples
./build-c.sh
./c_example
```

For external C projects, use `#include "libpqc.h"` and add the appropriate `-I` include directory. Use a compiler targeting the same architecture as the library.

## Python usage

`examples/py_example.py` demonstrates loading the shared library with `ctypes`, generating keys, encrypting UTF-8 text as Base64 and decrypting it.

After building, run it from the project directory:

```sh
python examples/py_example.py
```

## WebAssembly (JavaScript / TypeScript)

WASM uses the same cryptographic core and sealed-box format as the native C ABI. The browser build uses `getrandom` with `wasm_js` for secure randomness. The OS-specific protected-memory feature of dryoc is disabled for this target.

Requirements: Rust 1.89 or newer, rustup, wasm-pack. Install the build tool once:

```sh
cargo install wasm-pack --locked
```

Build both the browser ES module and the Node.js module:

```powershell
.\build-wasm.bat
```

On Linux/macOS:

```sh
./build-wasm.sh
```

Output: `pkg/libpqc.js`, `pkg/libpqc_bg.wasm`, `pkg/libpqc.d.ts` and corresponding Node.js files in `pkg-node/`. The TypeScript declarations are generated automatically by wasm-bindgen. No manually maintained declarations are required.

Browser example: run `python -m http.server 8000` in the project root and open `http://localhost:8000/examples/wasm_example.html`. Use HTTPS or localhost for the browser cryptography APIs. For TypeScript, see `examples/wasm_example.ts`; compile it using an ES module configuration (for example `tsc --target es2022 --module es2022 --moduleResolution bundler examples/wasm_example.ts --noEmit` after building WASM to type-check it).

Node.js (use a maintained version with Web Crypto support):

```sh
node examples/wasm_node_example.cjs
```

The Node example checks key derivation, sizes, binary and empty messages, Base64, tampered ciphertext, and invalid inputs.

| WASM export | Input / output |
|---|---|
| `generate_keypair()` | `KeyPair` with `public_key` and `secret_key` getters (`Uint8Array`) |
| `public_key_from_secret(secret_key)` | `Uint8Array` |
| `encrypt(public_key, plaintext)` | `Uint8Array` ciphertext |
| `decrypt(secret_key, ciphertext)` | `Uint8Array` plaintext |
| `encrypt_base64(public_key, plaintext)` | `string` |
| `decrypt_base64(secret_key, ciphertext)` | `Uint8Array` |
| `base64_encode(input)` | `string` |
| `base64_decode(input)` | `Uint8Array` |
| `get_version()`, `get_algorithm()` | `string` |
| `public_key_size()`, `secret_key_size()`, `ciphertext_overhead()`, `max_message_size()` | `number` |

Byte inputs are `Uint8Array`; Base64 text inputs are strings. Invalid inputs and authentication failures throw a JavaScript exception (string error message). Call `keys.free()` to drop the Rust keypair and zeroize its secret vector. Getters return independent copies, so clear the JavaScript secret key and plaintext arrays separately when finished. JavaScript and wasm-bindgen may retain additional copies; complete erasure of secrets in browser memory cannot be guaranteed. The 64 MiB plaintext limit is unchanged; WASM may require more memory for copies. A WASM panic may trap rather than unwind.

References: [dryoc](https://github.com/brndnmtthws/dryoc), [getrandom WASM configuration](https://docs.rs/getrandom/0.4.3/getrandom/), [wasm-pack build](https://wasm-bindgen.github.io/wasm-pack/book/commands/build.html).

## Buffer ownership and FFI safety

- Every output buffer is owned by the DLL. Release it only with `pqc_buffer_free`.
- `pqc_buffer_free` overwrites the buffer contents before releasing its allocation. This is especially important for the exported private key and decrypted plaintext.
- Do not free a buffer twice, modify its pointer/length, or pass a buffer not returned by this DLL to `pqc_buffer_free`.
- Input pointers must reference readable memory for the duration of the call. Output pointers must reference writable `pqc_buffer` structures.
- Pass distinct, non-overlapping output structures to `pqc_keypair_generate`.
- Input and output buffers must not be concurrently modified or freed while a function is using them.
- Maximum plaintext size is 64 MiB per operation. Base64 functions have corresponding bounded input sizes.
- The DLL does not persist keys. The application is responsible for secure private-key storage, backup and access control.

## Security notes

A sealed box encrypts for a recipient without identifying the sender. Anyone with the recipient's public key can create a valid ciphertext for that recipient. If sender identity or message provenance matters, add a suitable signature scheme and verify it independently.

`dryoc` documents that it has not undergone a third-party security audit. Treat this module as a cryptographic building block, not a complete key-management or messaging protocol. Review the library and your application's threat model before using it to protect sensitive production data.

## Checks

With the Rust toolchain installed:

```sh
cargo fmt --check
cargo test --release
cargo clippy --all-targets --all-features
cargo check --target wasm32-unknown-unknown
```

Validation of this source archive: C header resolution and compilation to an object were verified using GCC from `examples`; JavaScript syntax and POSIX shell syntax were checked. Rust and WASM compilation, native linking, and runtime cryptographic tests were not performed because the build environment lacks Rust and wasm-pack. The lockfile retains existing resolved versions with the added direct dependency entries; Cargo may refresh it on first build. Build outputs are not included.
