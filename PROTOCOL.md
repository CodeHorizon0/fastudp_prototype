# FastUDP Wire Protocol v4

## Cryptographic suite

X-Wing (ML-KEM-768 + X25519) sealed boxes: vendored `libpqc` 0.1.0 and
`dryoc` 2.0.1. Session encryption: ChaCha20-Poly1305. Key derivation:
HKDF-SHA256. Confirmations: HMAC-SHA256. Dependencies: [README](README.md#stack).

Sender authentication combines pinned keys, secret confirmation, and enrollment
tokens; X-Wing alone does not authenticate senders.

| Value | Bytes |
| --- | ---: |
| X-Wing public key | 1216 |
| Private seed, each party's random secret, SHA-256, HMAC | 32 |
| Sealed-box overhead | 1136 |
| Handshake nonce, session AEAD tag | 16 |
| Packet header | 34 |

## Wire format

Integers are unsigned, big-endian; strings are UTF-8. `||` means concatenation.
Reject unsupported versions, truncated or trailing data, and packets over 4096 bytes.

Header: `!4sBBH Q I I I H I`.

| Field | Type / value |
| --- | --- |
| Magic, version | `4s = FUDP`, `u8 = 4` |
| Message type | `u8` |
| Method and flags | `u16`: method high byte, flags low byte |
| Session ID | `u64` |
| Stream ID, sequence, request ID | Three `u32` fields |
| Path length | `u16 = 0` |
| Body length | `u32`; datagram length must equal `34 + body_length` |

Handshake headers set method, flags, stream, sequence, request ID, and path length
to zero. Session ID is zero for HELLO and discovery; otherwise it is assigned
by CHALLENGE.

## Pairing and discovery

Code: `fudp1:server_fingerprint:enrollment_token`. Both values are 32 bytes,
encoded as unpadded Base64URL: SHA-256 of the server key and a random token.
Invitations admit one new identity, expire after five minutes by default
(maximum one hour), and are limited to 16 active entries.

| Message | Body |
| --- | --- |
| KEY_REQUEST (14) | Random 16-byte nonce + 1216 zero padding bytes |
| KEY_RESPONSE (15) | Echoed nonce + 1216-byte server public key |

Both datagrams are 1266 bytes. Verify the key against the invitation or saved
pin before HELLO. Loopback clients may read the same OS user's protected server
profile for its public key and invitation.

Enrollment data travels inside encrypted HELLO. Reserve its token during the
handshake, release on timeout, and consume after valid PROVE. Existing client
keys cannot be replaced by an invitation.

## Handshake

`seal(pk, data)` and `open(sk, data)` denote `libpqc` sealed-box operations.
`HELLO_packet` and `CHALLENGE_packet` include their headers.

1. The client generates ephemeral keypair `E`, secret `C`, and nonce `cnonce`.
   HELLO encrypts this payload to the server public key:

   ```text
   FUDP4H01 || timestamp_u64 || cnonce || client_id_length_u16 || client_id ||
   SHA256(server_public) || SHA256(client_public) || E.public || C || enrollment_flag
   ```

   Flag `1` appends `client_public || enrollment_token`; flag `0` appends nothing.
2. The server validates the timestamp and client key or invitation, then
   generates secret `S`, `snonce`, and a nonzero session ID:

   ```text
   I = seal(client_public, FUDP4S01 || SHA256(HELLO_packet) || snonce || S)
   P = FUDP4C01 || SHA256(HELLO_packet) || cnonce || snonce || len(I)_u16 || I
   CHALLENGE_body = seal(E.public, P || HMAC(C, FUDP4C01 || challenge_header || P))
   ```

   The header contains the computed ciphertext length.
3. The client opens CHALLENGE with `E.private`, verifies its context and HMAC,
   then opens `I` with its long-term key. Both parties derive:

   ```text
   T = SHA256(HELLO_packet || CHALLENGE_packet)
   key = HKDF-SHA256(IKM=C || S, salt=T, info="FastUDP-v4/X-Wing/" || label, length=32)
   ```

   Labels: `client-write`, `server-write`, `client-confirm`, `server-confirm`.
   PROVE and ACK use the corresponding confirmation key:
   `HMAC(key, "FUDP4/confirmation" || own_header || T)`.
4. After valid PROVE, the server persists enrollment, consumes its invitation,
   creates the session, and sends ACK. After verifying ACK, the client enables
   application traffic and saves network trust.

Retries reuse packet bytes. Cache CHALLENGE by source address and HELLO hash.
Duplicate PROVE returns ACK for an active session, never restores a closed one.
Each connection derives fresh keys. PSK, tickets, and downgrades are unsupported.

## Session packets

Use separate directional keys and the complete header as AEAD additional data.
Flags: encrypted=`1`, RESPONSE=`1|2`. REQUEST method codes occupy the high byte:
`1 GET`, `2 POST`, `3 PUT`, `4 DELETE`, `5 PATCH`; other messages use zero.

Nonce: `stream_id_u32 || sequence_u64`. Sequence is limited to `0xffffffff`
by its wire field. Increment per stream for each encryption; retries reuse
ciphertext. Reject overflow. Application streams: `0..0xfffffffe`;
control stream: `0xffffffff`.

| Message | AEAD plaintext |
| --- | --- |
| REQUEST | `path_length_u16 || path_utf8 || body` |
| RESPONSE | `status_u16 || content_type_length_u16 || content_type_utf8 || body` |

Authenticate before updating the 64-position replay window. Cached duplicates
must match the original packet hash and return stored response ciphertext;
in-flight duplicates do not rerun handlers.

CLOSE, FRAME_ACK, PING/PONG, and path checks use session AEAD. Address migration
requires valid AEAD and a response to a random 16-byte PATH_CHALLENGE before
application responses use that address. Headers and UDP metadata remain visible.
No application-level fragmentation is provided.
