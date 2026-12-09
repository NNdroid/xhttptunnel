# HTTP-only handshake and tunnel confidentiality

> Status: implementation audit completed; protocol design proposal pending review.
>
> Audited runtime baseline: `main` at `cc90fb9931cf5835503ab70fb4bec8da7acbca85`.
>
> This branch remains documentation-only. It contains no runtime or wire-format changes.

## Executive findings

1. **The current HTTP-only handshake is authenticated, not encrypted.** The PSK itself is not sent, but request signatures, session configuration, response signatures, session identifiers, and routing metadata are visible on an HTTP origin leg.
2. **Session Config is an authenticated capability exchange, not a key exchange.** Offers and answers are Base64URL-encoded and HMAC-authenticated. Base64 is encoding, not confidentiality. No ephemeral shared secret is established.
3. **Protocol-v5 Stream frames are authenticated but plaintext.** Directional keys are derived from the PSK with HKDF-SHA256, and HMAC-SHA256-128 covers frame metadata and payload. There is no AEAD encryption.
4. **A CDN that terminates client TLS can read all HTTP plaintext.** If the CDN-to-origin leg is HTTP, that leg is also observable. Only an application-layer end-to-end encryption layer can hide contents from an untrusted CDN or origin-path observer.
5. **There is no live Bearer-token fallback in the audited authorization path.** Some comments still describe one, but `serverState.authorize` requires a URL session salt, derived header names, a signed protocol generation, and a valid MAC. The comments in `server.go` are stale and should not be treated as evidence of a runtime Bearer path.
6. The current server can still accept older *signed polling generations* when `min_proto_version=0`; Stream endpoints themselves require protocol v5. A future confidentiality protocol should be a hard cutover, with no v5 fallback, as requested.

## Verified current wire behavior

### Session identity and header names

- The client creates a 16-byte cryptographically random session ID and renders it as 32 hexadecimal characters.
- In strict PSK mode, the session ID is carried in the URL query parameter `s`. The server reads it before deriving header names.
- Each protocol header name is derived as a truncated HMAC-SHA256 over a domain, the session ID, and a numeric header slot. The current derived name contains 8 HMAC bytes (64 bits), rendered as 16 hex characters after `X-`.
- Derived names obscure protocol field names; they do **not** encrypt header values. The URL session ID is public and can appear in CDN, reverse-proxy, and access logs.

### Request authentication

The current client offers authentication generation 5. The request-authentication implementation has these properties:

- A fresh 16-byte nonce is generated for each request using `crypto/rand`; it is sent as 32 hexadecimal characters.
- The PSK is not sent as a header value. The request carries a full HMAC-SHA256 signature.
- Current generation-5 requests use the v3 signed message. It binds the nonce, session ID, network, target, HTTP method, protocol generation, body kind, and the wire-form sequence/ack/pad counters.
- Poll bodies are bounded and covered by a SHA-256 body digest authenticated with a separate HMAC domain.
- Continuous Stream uploads cannot be hashed as one bounded HTTP body; their individual frames are authenticated separately.
- Counter values are masked with an HMAC-derived mask, but masking is not encryption and does not hide the other request fields.
- The capability field (`X-Features`) is deliberately excluded from the request signature. The downstream marker is also not part of the v3 message. This was designed to allow middleboxes to strip transport hints, but it means security-relevant capability decisions must not rely on those unsigned fields in a future protocol.

The current response signature binds the request nonce, masked response counters, and a SHA-256 digest of the response body. It does not bind the HTTP status code or every response header. Capability/advertisement headers are not part of that response MAC.

### Session Config exchange

The pre-session endpoint is `/.well-known/session-config`.

- The offer/answer is a canonical Base64URL value containing a wire-encoding version, protocol version, chunk size, window size, poll-worker limit, long-poll timeout, transport modes, and the pad-body flag.
- The offer and answer are authenticated with HMAC-SHA256 under the PSK, using the domain `xhttptunnel/session-config/v1` and the session ID.
- The server authenticates the request, verifies the empty request-body digest, verifies the offer MAC, negotiates bounded values, and returns a MAC-authenticated answer.
- The client verifies the answer and echoes the negotiated result with a MAC on its first data request. The server confirms that the accepted configuration matches the pending result before consuming it.
- These values are authenticated but remain visible in HTTP headers. The exchange does not perform Diffie-Hellman, does not establish a fresh shared secret, and does not encrypt the offer or answer.

### Stream frame authentication

Protocol v5 uses one mandatory frame MAC algorithm: `hmac-sha256-128-v2`.

- Directional frame keys are derived with HKDF-SHA256 from the PSK, using the v2 salt/domain and a length-prefixed context containing the session ID, network, target, and direction.
- The truncated 128-bit HMAC covers the frame envelope metadata and payload. Padding bytes are excluded; the pad length is in the authenticated envelope.
- The frame payload itself remains plaintext. HMAC detects tampering and authenticates the peer; it does not provide confidentiality or forward secrecy.
- The frame keys are static for the session direction. They are PSK-derived, not derived from ephemeral DH contributions.

## Replay, downgrade, and credential findings

### Replay state

- Request nonces are checked in a sharded in-memory replay window with a 120-second TTL.
- The replay window is process-local and is not persisted. A process restart clears it. A captured, still-valid signed request may therefore be eligible for replay after a restart if the rest of the request remains acceptable.
- Stream sequencing and the session receive window provide additional duplicate/overlap handling, but they are not a replacement for a transcript-bound handshake replay policy.

### Protocol generations

- `authProtoVersion` is 2, `bodyProtoVersion` is 3, `streamFrameAuthProtoVersion` is 5, and `offeredProtoVersion` is 5.
- The server's optional `min_proto_version` defaults to 0 (accept all signed generations). Thus older signed polling generations can still be accepted unless the operator raises the minimum. Stream handlers independently reject pre-v5 peers.
- `tunnelProtoVersion` remains 1 and is written in responses, while request `X-Ver` carries the offered authentication/capability generation. The next protocol should use unambiguous request/response version fields and bind the selected version into the authenticated transcript.
- The current client does not silently downgrade a v5 Stream session to an older Stream MAC. The next confidentiality protocol should preserve that fail-closed behavior and reject all prior generations rather than retaining a compatibility fallback.

### Bearer-path comment mismatch

The `authorize` implementation in `server.go` does not read `Proxy-Authorization` or `X-Auth-Token`; it requires the session URL salt, derives names for configured PSKs, requires a signed generation, and verifies the request MAC. `X-Auth-Token` and `Proxy-Authorization` still appear in redaction/scrubbing comments and helper code, and the `authorize` comment still describes a legacy bare-token path. Those comments are stale. A small documentation cleanup should remove the misleading claim; it is not evidence that the runtime currently accepts Bearer credentials.

### Offline PSK guessing

The PSK is never sent directly, but observed HMAC values would permit offline guessing if the PSK were weak. The deployment assumption is now a uniformly random 256-bit PSK, which makes exhaustive guessing infeasible. Enforce the exact key length and entropy-generation policy at configuration boundaries; reject passphrases rather than attempting to make them safe with HKDF.

## HTTP-only trust boundary

| Network segment | What is protected today | What remains visible |
|---|---|---|
| Client to CDN over HTTPS | TLS protects bytes in transit to the CDN | The CDN sees HTTP headers and bodies after TLS termination |
| CDN to origin over HTTP | HMACs detect some modifications | Session ID, request/response metadata, configuration, Stream payloads |
| Direct client to origin over HTTP | HMACs detect authenticated-field/body modification | All HTTP values and tunnel payload bytes |

A trusted CDN can be part of the transport trust boundary. An untrusted CDN cannot be prevented from reading current contents by the existing HMACs. If confidentiality is required against the CDN, the application protocol must encrypt the handshake and data end-to-end.

## Proposed next protocol: hard-cutover PSK-authenticated ephemeral exchange

The next generation is provisionally called **v6**. It should be a new protocol generation, not an extension with fallback to v5.

### PSK policy

The deployment uses a **high-entropy random PSK**, not a human-memorable password.

- Require exactly 32 bytes (256 bits) of uniformly random PSK material generated by a CSPRNG. Encode it for configuration transport (for example, canonical unpadded Base64URL or hex), then decode and validate the exact byte length before use.
- Do not accept arbitrary passphrases, silently hash short strings into a PSK, or add a password KDF as a substitute for entropy. HKDF is a key-derivation function, not password hardening.
- Generate and provision a distinct random PSK per security boundary / deployment where practical. Rotate by coordinated replacement; never log, expose in diagnostics, or include it in URLs or protocol messages.
- A single PSK shared by many clients authenticates group membership, not an individual client identity: any holder can impersonate another holder. Use per-client or per-trust-domain PSKs if isolation, attribution, or individual revocation is required.
- Existing low-entropy or human-readable credentials must be replaced with newly generated random PSKs during the v6 cutover. Do not retain a compatibility mode that accepts them.

### Cryptographic construction

Use the standardized Noise handshake pattern **`Noise_NNpsk0_25519_ChaChaPoly_SHA256`** as the v6 baseline, implemented with a maintained, reviewed Noise library. Do not implement the Noise state machine or cryptographic primitives from scratch. This pattern uses X25519 ephemeral Diffie-Hellman, mixes the 32-byte PSK into the handshake, and uses ChaCha20-Poly1305 for authenticated encryption. The Noise specification defines PSK mode for a 32-byte shared secret and requires fresh ephemeral keys before encrypted data is sent. See the [Noise Protocol Framework PSK specification](https://noiseprotocol.org/noise.html#pre-shared-symmetric-keys).

Use the Noise handshake hash / transcript state as specified by the selected pattern; do not create a parallel, bespoke transcript-MAC construction. Bind application context through a canonical, versioned Noise prologue and encrypted handshake payloads. The prologue and payload encoding must unambiguously bind:

- protocol generation v6 and the exact Noise protocol name / cipher suite;
- initiator and responder roles and the direction of each message;
- opaque session ID and intended transport context;
- both peers' session-configuration offers and the selected result;
- all security-relevant capabilities and downgrade-sensitive options.

### Go implementation candidate review

The current repository targets Go 1.26.1. The first candidate is `github.com/flynn/noise` (BSD-3-Clause), currently at commit `4b6680e215` during this audit:

- Its module declares Go 1.24 and supports the `HandshakeNN` pattern with `PresharedKeyPlacement: 0`, which constructs the `NNpsk0` pattern.
- Its source contains PSK handshake tests and the upstream Noise test-vector suite includes `Noise_NNpsk0_25519_ChaChaPoly_SHA256` vectors.
- The repository was recently updated with standard-library X25519, standard-library testing, message-size bounds, and CI updates.
- The API returns directional transport cipher states after handshake completion. Its ordinary `Encrypt` / `Decrypt` methods advance ordered nonces, which cannot be shared directly across independently scheduled HTTP/2 and HTTP/3 requests. The library also exposes an explicit-nonce `Cipher()` primitive for out-of-order protocols; this is intentionally low-level and must be wrapped with a per-direction monotonic nonce allocator, authenticated record sequence, concurrency-safe AEAD access, and a bounded replay window. No code may call it without that wrapper and tests proving nonce uniqueness under concurrent sends and safe out-of-order receives.

The alternatives checked include `github.com/tetsuo/noise` (currently declares Go 1.27.4, above this repository's Go 1.26.1 baseline) and `github.com/go-i2p/noise` (currently declares Go 1.26.3). They are not the first choice without a deliberate toolchain upgrade and a separate API/concurrency review.

This is a **candidate, not yet an unconditional dependency approval**. Before adding it to runtime code, pin the exact commit, inspect the full PSK and state-machine implementation, run the complete upstream test-vector suite including the selected ChaChaPoly/SHA256 pattern, verify the license and dependency graph, and add repository-owned tests for malformed/replayed/reordered handshake messages, context binding, and concurrent transport records. Compare it against other Go implementations; reject libraries requiring a newer Go toolchain than the project or lacking the required pattern and test vectors.

The NNpsk0 exchange must carry encrypted handshake payloads in both directions so each side proves possession of the PSK before the session is accepted. The server must not allocate or expose a usable tunnel session until it has authenticated the client's encrypted handshake payload and completed the required responder/client key-confirmation steps. The client must not send tunnel data until it has authenticated the server's encrypted handshake payload. Reject malformed, truncated, duplicated, out-of-order, or context-mismatched handshake messages.

The handshake must provide mutual PSK-possession authentication, forward secrecy against later PSK compromise (assuming ephemeral private keys are erased and the Noise pattern is used correctly), role separation, and explicit key confirmation. Fresh ephemeral keys are mandatory for every handshake; never reuse ephemeral private keys or Noise handshake state.

### Encrypted data frames

If HTTP-only mode is intended to protect tunnel contents, frame HMAC alone is insufficient. Replace the v5 frame MAC with AEAD:

- Use a standard AEAD such as ChaCha20-Poly1305 or AES-GCM.
- Authenticate the frame metadata as associated data.
- Encrypt the payload and authenticate it in the same operation.
- Use an independent monotonic frame counter per direction for AEAD nonces. Do not reuse TCP byte sequence or acknowledgement values as a nonce unless uniqueness for every control/data frame is formally guaranteed.
- Derive fresh traffic keys from each successful ephemeral handshake. A reconnect performs a fresh handshake and receives fresh keys/nonces.
- Keep replay-window and sequence-window checks in addition to AEAD verification; authenticate before exposing payload bytes to reassembly.

Poll bodies and any other tunnel-data path must receive equivalent end-to-end protection. Encrypting only Stream frames while leaving polling bodies plaintext would leave a confidentiality downgrade path.

### Metadata that remains visible

Application-layer encryption does not hide the outer IP addresses, CDN hostname, HTTP method/path, packet timing, or ciphertext lengths. The session ID should remain random and opaque; target/network and detailed configuration should move inside the encrypted handshake where practical. Padding can reduce length leakage but cannot eliminate traffic analysis.

## Compatibility and rollout

The user has explicitly chosen not to retain old-protocol compatibility for the new Stream protocol. Apply the same policy to the new confidentiality generation:

- v6 is a hard cutover. v6 clients and servers must be upgraded together.
- A v6 endpoint rejects v5 and older protocol generations; no automatic HMAC-only, plaintext, or poll fallback is permitted after a v6 handshake is attempted.
- Make the minimum protocol default enforce v6 for the new mode; do not leave `min_proto_version=0` as an implicit downgrade path.
- Do not retain the stale legacy Bearer path in comments or code.
- Publish the new wire-format vectors and update both endpoints as one coordinated deployment.

## Implementation phases

1. Freeze the threat model, transcript format, nonce rules, key schedule, and wire vectors.
2. Implement and test the PSK-authenticated ephemeral handshake and key confirmation without creating sessions before completion.
3. Encrypt Session Config and remove direct-PSK configuration MACs from the new protocol path.
4. Add directional AEAD frame protection to Stream and poll data paths, including nonce/replay enforcement.
5. Enforce v6-only behavior and remove older authentication-generation branches from the new endpoint.
6. Run HTTP/1.1, HTTP/2, HTTP/3, CDN, weak-network, cross-platform, 32-bit, race, fuzz/property, and performance validation.

## Acceptance criteria

- Packet captures on an HTTP-only origin path reveal no PSK, session configuration values, target/network values carried inside the encrypted handshake, or tunnel payload plaintext.
- A CDN terminating client TLS cannot decrypt the application-layer handshake or tunnel data.
- PSK impersonation, active tampering, replay, reflection, unknown-key-share, cross-session substitution, and downgrade attempts fail closed.
- Both Finished/key-confirmation messages are required before session creation.
- Directional keys and AEAD nonces are unique; no nonce reuse occurs across frames, reconnects, or directions.
- Stream and poll data paths are both encrypted; no plaintext fallback exists.
- HTTP/1.1, HTTP/2, and HTTP/3 plus CDN deployments pass interoperability and regression tests.
- The new protocol is documented as a coordinated hard cutover.

## Scope of this tracking PR

- This PR remains draft and documentation-only.
- No runtime protocol changes are included here.
- The current Stream-v5 HMAC implementation and OOO receive-buffer implementation are already merged separately.
