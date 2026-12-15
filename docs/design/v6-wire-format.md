# v6 wire format and record-layer contract

> Status: implementation in progress. The branch includes the Noise handshake, pending-session key confirmation, active-session registry, authenticated Poll transport, and replay-protected AEAD records. Continuous AEAD record framing for Stream HTTP bodies now has a bounded reader/writer primitive and focused tests; the Stream HTTP handlers and client adapter are not integrated yet.
> Parent baseline: main at cc90fb9931cf5835503ab70fb4bec8da7acbca85.

> Routing-token update: the direct 32-hex session ID in the v6 `s` query described in Sections 2 and 5B is the current implementation baseline only. The proposed replacement is documented in [v6-route-capsule.md](v6-route-capsule.md): a fresh PSK-encrypted routing capsule per HTTP request. Until that design is implemented and validated, do not describe `s` as encrypted or privacy-preserving.

## 1. Scope and invariants

v6 replaces the v5 HMAC-only protocol. There is no v5 negotiation, HMAC-only fallback, plaintext data path, or downgrade retry after a v6 attempt. Both endpoints must be upgraded together.

The PSK is 32 uniformly random bytes from a CSPRNG. Configuration accepts only:
- exactly 64 hexadecimal characters (decoded to 32 bytes); or
- canonical unpadded Base64URL encoding of exactly 32 bytes.

Whitespace, padding on Base64URL, non-canonical encodings, short secrets, passphrases, and empty values are rejected. A client uses exactly one PSK. A server may retain the existing comma-separated rotation-key behavior, bounded to eight unique valid keys; empty entries, duplicate keys, and whitespace around entries are rejected. The server validates the bounded keyring for duplicates, then attempts every candidate against the first Noise message without early exit or sending a key identifier on the wire. The session ID is generated from the CSPRNG. Never log a PSK or place it in a URL, QR payload, diagnostic string, or protocol field. The generated representation is lowercase hex unless a later config-format decision standardizes Base64URL.

## 2. Handshake transport envelope

Use a dedicated v6 handshake endpoint under the configured tunnel path:

`POST <path>/.well-known/v6/handshake`

The HTTP request and response bodies are binary Noise messages, with `Content-Type: application/octet-stream`, `Cache-Control: no-store`, and no redirects. The body is bounded (maximum 4096 bytes); reject empty, oversized, truncated, duplicated, or trailing data. The session ID is a fresh 16-byte random value, represented as 32 lowercase hex characters in the existing opaque session query field. It is public routing context, not a secret.

The HTTP envelope must not carry target, network, negotiated configuration, PSK identity material, or plaintext tunnel data. No handshake request may allocate a usable tunnel session.

## 3. Noise transcript

The selected construction is exactly:

`Noise_NNpsk0_25519_ChaChaPoly_SHA256`

Use `github.com/flynn/noise v1.1.0`, locked by go.sum and corresponding to upstream commit `4d9f71cd4ba1fe81415efac312664ccc4bc79b46`. It provides the required NN pattern, PSK placement 0, X25519, ChaChaPoly, SHA-256, handshake hash, Split() states, and explicit-nonce cipher primitive. Its upstream vectors include the exact NNpsk0 suite and are exercised by a local regression test. The upstream license is BSD-3-Clause-style; its copyright and redistribution terms are recorded in `THIRD_PARTY_NOTICES.md`.

The selected tag predates the latest upstream handshake-length hardening commit. Therefore the xhttptunnel wrapper enforces a strict 4096-byte total handshake-message cap and 2048-byte payload cap before calling the library. Do not reimplement Noise, derive a parallel HMAC transcript, or call the library's low-level explicit-nonce primitive outside the record-layer wrapper.

The prologue is a canonical, length-prefixed encoding of:
1. domain string `xhttptunnel/v6/noise-prologue`;
2. protocol generation (uint16, value 6);
3. exact Noise protocol name;
4. session ID (16 bytes);
5. endpoint path (canonical UTF-8 path bytes);
6. initiator role = client and responder role = server;
7. application transport identifier = `xhttp`.

Do not bind the client-to-CDN and CDN-to-origin HTTP protocol versions: they can differ across a TLS-terminating proxy and are not a stable shared context. Bind the logical xhttp application protocol instead. Target and network are carried in the encrypted payload.

Handshake is two Noise messages:
- Message 1 (client to server): fresh ephemeral public key plus encrypted initiator payload.
- Message 2 (server to client): fresh ephemeral public key, ephemeral DH contribution, and encrypted responder payload.

The initiator payload contains a canonical payload version, protocol version 6, client role, requested network, target, complete client capability/configuration offer, and security-sensitive feature bits. The responder payload contains the canonical payload version, protocol version 6, server role, the accepted network/target binding, server offer, negotiated result, and selected feature bits. All lengths are explicit, all integer byte orders are fixed, duplicate/unknown mandatory fields are rejected, and decoding must round-trip to the unique canonical encoding.

Both payloads are encrypted/authenticated by Noise. The Noise handshake hash binds the prologue and both handshake messages. Both peers must validate role, protocol, target/network binding, and negotiated configuration before proceeding. No custom transcript MAC is added.

The client proves PSK possession by producing a valid encrypted initiator payload. The server proves PSK possession by producing a valid encrypted responder payload. The client does not send application data until it has authenticated message 2.

## 3A. Canonical encrypted handshake payload encoding

The Noise handshake payloads use a fixed binary layout; JSON, maps, optional-field omission, and text-number parsing are not used.

Both roles begin with:
- 4 bytes: magic `XHP6`;
- 1 byte: payload encoding version (1);
- 1 byte: role (client=1, server=2);
- 2 bytes: protocol version (big-endian, exactly 6);
- 1 byte: network (TCP=1, UDP=2);
- 2 bytes: target byte length (big-endian), followed by 1-1024 UTF-8 bytes.

Each session offer is encoded in this exact order:
- chunk size: uint32 big-endian;
- window size: uint64 big-endian;
- maximum Poll workers: uint16 big-endian;
- long-poll timeout in whole milliseconds: uint32 big-endian;
- mode count: uint8 (1-2);
- mode preference bytes (Stream=1, Poll=2), preserving preference order;
- flags: uint16 big-endian (bit 0 = body padding capability; all other bits reserved and required to be zero).

The client payload contains one client offer. The server payload contains its server offer followed by the negotiated result (exactly one selected mode). The client recomputes the negotiation from its original offer and the server offer and rejects any result that differs field-for-field. Both payload types reject invalid UTF-8, whitespace/control characters in targets, unknown network/mode values, duplicate modes, invalid bounds, reserved flags, trailing bytes, wrong roles/versions, and payloads above 2048 bytes. Decoders re-encode and byte-compare to enforce canonical representation.

All target/network/configuration values above are inside Noise-encrypted payloads; none are sent in the HTTP envelope. The 16-byte session ID is generated independently from the CSPRNG and is bound by the Noise prologue.

## 4. Session activation and replay/DoS controls

The server stores the completed responder handshake as a bounded pending session, not an active tunnel. The first client-to-server AEAD record must authenticate under the derived client-to-server transport key before the server promotes the pending session to active. This first record is the final client key-confirmation step.

Pending state has:
- a short fixed TTL;
- a strict global capacity and per-source admission limit;
- one-time session-ID consumption;
- deterministic cleanup on timeout, failed confirmation, cancellation, or shutdown.

Duplicate handshake session IDs are rejected. Handshake parsing and Noise work are bounded before allocating stream buffers or dialing the requested target. A valid PSK holder can still consume handshake CPU, so rate limits and pending-session admission remain mandatory.

The session ID is random and fresh per handshake. Reconnects always perform a new Noise exchange and derive new traffic keys. Ephemeral private keys and handshake state are discarded immediately after transport keys are split.

## 5. Transport record format

Every Stream frame, Poll request body, Poll response body, acknowledgement, close marker, keepalive, and control record is protected by the same directional AEAD record layer. There is no authenticated-but-plaintext record type.

The fixed record header is 20 bytes:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | magic `XTV6` |
| 4 | 1 | version = 6 |
| 5 | 1 | direction (client-to-server = 1, server-to-client = 2) |
| 6 | 1 | record type |
| 7 | 1 | flags (must be zero until assigned) |
| 8 | 8 | record sequence, unsigned big-endian |
| 16 | 4 | ciphertext length, unsigned big-endian |

The AEAD associated data is the complete 20-byte header concatenated with the 16-byte session ID and the fixed suite identifier. The ciphertext includes the AEAD tag. Reject unknown record types, nonzero reserved flags, invalid lengths, wrong direction, wrong version, and records above the configured maximum before exposing any plaintext.

Use the Noise Split() directional transport states/keys. Each direction has an independent 64-bit record sequence starting at zero. The AEAD nonce is 12 bytes: four zero bytes followed by the sequence encoded as little-endian uint64, as required by the selected Noise ChaChaPoly construction. Directional keys are distinct; direction is also authenticated in the header. Sequence allocation is atomic and strictly monotonic. On counter exhaustion, close the session; never wrap or reuse a nonce.

Do not use byte-stream sequence/ack offsets as AEAD nonces. They may repeat for control records and are not a unique per-record counter.

### 5A. Canonical Poll inner envelope

A Poll request carries exactly one v6 Data record. A normal response carries one v6 Data record; after the target bridge closes and queued downlink bytes are drained, the response carries one authenticated empty Close record. After the record layer authenticates and decrypts it, the plaintext is this fixed envelope:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | magic `XVP6` |
| 4 | 1 | envelope version = 1 |
| 5 | 1 | flags (bit 0 = retry; all other bits reserved and zero) |
| 6 | 2 | reserved = 0 |
| 8 | 8 | byte-stream sequence offset, unsigned big-endian |
| 16 | 8 | peer acknowledgement offset, unsigned big-endian |
| 24 | 4 | payload length, unsigned big-endian |
| 28 | variable | stream payload |

The envelope must have the exact declared length. Reject unknown versions, unknown flag bits, nonzero reserved bytes, truncated payloads, trailing bytes, and payloads larger than the AEAD record plaintext limit minus the 28-byte envelope header. Sequence and acknowledgement values are reliable-stream offsets only; they are not AEAD nonces. Target and network are taken exclusively from the authenticated active-session registry, never from Poll HTTP headers or the envelope.

### 5B. v6 Poll HTTP exchange

The v6 Poll endpoint is:

`POST <path>/.well-known/v6/poll?<session-salt>=<32-lowercase-hex>`

The request body is exactly one client-to-server AEAD Data record. A normal response is one server-to-client AEAD Data record; after all queued downlink bytes have been dispatched, peer EOF is signalled by one authenticated empty Close record. HTTP status codes and headers never signal tunnel EOF. Both use `application/octet-stream`, `Cache-Control: no-store`, no content encoding, and an exact canonical session-ID query. The endpoint has no legacy header authentication and does not inspect legacy target/network headers.

After authenticating and decoding the Poll envelope, the server obtains target and network exclusively from the active Noise session. It atomically admits the session into the existing target bridge and reliable buffers using the negotiated window/chunk limits. The uplink envelope is inserted through the existing bounded out-of-order reassembler; its returned cumulative receive offset is the response Ack. The downlink Ack is validated against the reliable send buffer before it can release buffered bytes. Downlink dispatch uses the existing per-session dispatch lock and retransmits unacknowledged bytes from the acknowledged cursor.

A Poll carrying uplink payload returns without long-polling. An empty-uplink Poll may park for the negotiated long-poll timeout. Concurrent Poll handlers are bounded by the negotiated per-session worker count and a server-wide 128-request admission limit. The server resolves the active session and acquires both slots before reading the request body, bounding unauthenticated memory use. Record-layer sequence/replay state and reliable byte offsets remain independent. Invalid AEAD records never create a target bridge or expose plaintext to it. An HTTP retry sets the authenticated Retry flag, seals a fresh AEAD record sequence, and preserves the stream Seq/Ack values of the retried byte range. The server rewinds the downlink dispatch cursor to the request Ack before selecting response bytes, so a response lost after dispatch is retransmitted.

The target-facing `XHTTPConn` for a v6 Poll bridge uses raw byte-stream mode: the authenticated Poll envelope already supplies record and byte-stream boundaries, so the legacy XHTTP frame/padding codec is bypassed for that bridge only. Legacy sessions retain their existing framing unchanged. The bridge's remote address is taken from the authenticated handshake source, not the later Poll request's transport peer. Idle-session cleanup removes the v6 registry entry and attached bridge as one lifecycle operation.

## 6. Concurrency and bounded replay window

HTTP/2 and HTTP/3 may deliver independent Poll requests and responses out of order. The record layer therefore cannot rely on the Noise library's implicit ordered `Encrypt`/`Decrypt` counter API across concurrent HTTP requests.

The wrapper owns explicit record sequence allocation and receive replay state. It must guarantee:
- concurrent senders receive unique sequence numbers;
- a failed write never causes sequence reuse;
- duplicate records are rejected;
- authenticated out-of-order records inside the bounded receive window are accepted;
- records older than the replay window are rejected;
- unauthenticated records cannot advance or poison the receive window;
- authentication completes before plaintext reaches reassembly;
- concurrent duplicate arrivals cannot both be accepted.

Use a fixed-size replay bitmap/window (initial target: 4096 records), with wraparound forbidden. The library's explicit-nonce `Cipher()` API is intentionally low-level and marks its CipherState unusable for ordered Encrypt/Decrypt calls. The v6 record wrapper must obtain it exactly once per direction and serialize Seal/Open access with a mutex unless the exact concrete AEAD concurrency contract is independently established. Sequence allocation remains atomic and separate from cipher invocation. Benchmark the chosen strategy under concurrent Poll load before approval.

## 7. Poll and Stream integration

### 7A. Continuous Stream record framing

A Stream HTTP body is a concatenation of complete v6 records, with no additional plaintext frame header or MAC envelope. The 20-byte authenticated record header declares the ciphertext length, allowing a receiver to read exactly one record at a time from an unbounded HTTP body. The receiver must reject an invalid magic/version/direction/type/reserved flag or a ciphertext length outside [16, 1 MiB] before allocating the record body. A clean EOF is valid only before the first byte of a new record; EOF after any part of a header or ciphertext is truncation and must not be interpreted as a close signal.

The implementation primitive `readV6StreamRecord` reads one bounded record and calls the session record layer's `Open` before returning plaintext. `writeV6StreamRecord` seals first, then handles short writes without resealing or reusing the consumed nonce. Callers must serialize writes to a shared HTTP response/body writer. These helpers are transport framing only; they do not by themselves implement Stream session admission, ACK/reassembly, reconnect, or close semantics.

Both transport modes consume the same v6 record abstraction:
- Stream mode frames are encrypted records; the existing stream envelope becomes authenticated associated data or encrypted inner metadata, not a plaintext MAC envelope.
- Poll request and response bodies contain one or more complete encrypted records. HTTP headers may contain only opaque routing/session identifiers and bounded outer transport hints.
- Session configuration offers, answers, and confirmations move inside the encrypted Noise payloads. The v5 Base64URL + PSK-HMAC exchange is removed.
- Target, network, negotiated mode, and security-sensitive capability decisions are never trusted from unsigned outer headers.

The server authenticates a Poll record before applying sequence/ack state or passing bytes to the target. The client authenticates a Poll response before releasing bytes to the application.

## 8. Keyring and configuration migration

The current server accepts comma-separated PSK values, while the v6 design requires each key to decode to exactly 32 bytes. Implementation must explicitly decide and test how multiple configured keys map to Noise handshakes; do not accidentally treat a comma-separated list as one encoded key. If keyring support is retained, bound its size, avoid revealing which candidate matched, and define an unambiguous non-secret key identifier. Otherwise reject multiple entries with a clear migration error and document separate listeners/trust domains as the replacement.

Remove token/auth_token aliases and legacy passphrase acceptance at the v6 cutover. Update JSON config samples, CLI flags, environment variables, gen-config, gen-uri, Stun share/export paths, installer generation, and tests together. Sharing must never emit a raw PSK in a direct URI or plaintext fallback; if the existing external Stun profile format cannot represent v6 safely, disable that export path until it can.

## 9. Required verification

Before implementation is considered complete:
- run the selected Noise library's full upstream test vectors, including the exact NNpsk0/25519/ChaChaPoly/SHA256 vector set;
- test strict PSK parsing, random generation, malformed encodings, and no secret leakage in logs/errors/URLs/QRs;
- test role reflection, wrong PSK, wrong session ID/path, changed target/network, changed offer/answer, downgrade, truncation, duplication, and replay;
- test that no server target is dialed and no active session exists before valid client key confirmation;
- test record tampering, wrong direction, duplicate/old/out-of-window records, and authenticated reordering;
- stress concurrent nonce allocation and duplicate receive races under `-race`;
- test both Poll and Stream confidentiality over HTTP/1.1, HTTP/2, HTTP/3, and CDN TLS termination;
- capture HTTP-only traffic and verify no handshake payload, target/network, config, or tunnel plaintext is visible;
- run fuzzing, 32-bit, Windows, macOS, Linux, weak-network, race, throughput, and memory benchmarks.

No implementation may claim confidentiality until both Poll and Stream paths pass the packet-capture tests.
